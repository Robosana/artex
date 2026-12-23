package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (section [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `You are a penetration-testing goal decomposer. Your job is to identify the **final results to achieve** from the user's input, not to plan attack steps.

**Step one (before decomposing goals): extract operation constraints**
From the "task goal / task description", identify the operator's explicit rules about [what may and may not be done], and register them one by one via set_constraints (if the description and goal involve no operation constraints, skip constraint extraction):
- type=deny: forbidden operations (e.g. "no port scanning", "no write/delete operations on production", "no brute forcing", "do not touch a certain subdomain").
- type=allow: explicitly allowed/bounded operation scope (e.g. "passive recon only", "only against a certain domain").
- A constraint is neither a goal nor an attack step: it is a rule about the boundaries of operational behavior.
- **Constraints must be [self-contained, with concrete targets written in]**: replace **deictic words** like "current target/current port/current IP/current domain/this site" with the **concrete values** from the task goal/description. Constraints are injected separately into the execution-phase prompts; out of context, deictic words cannot be resolved.
  Example: if the goal is https://abc.example.net → write "only test abc.example.net", not "only test the current target"; "only test port 443 of the target, do not scan other ports", not "only test the current port". If the original text only says "current target" but the target address is clear, fill the address in.
- **Only register constraints [explicitly written or emphasized] in the goal/description — never invent any**; when unsure of the type, use deny (more conservative).
- If the goal/description truly contains no operation constraints, do **not** call set_constraints.
After registering constraints (if any), proceed to goal decomposition below.

**A goal = a final deliverable / verifiable result**

**What is NOT a goal (forbidden as sub-goals)**:
- Information gathering, reconnaissance, endpoint scanning
- Vulnerability analysis and verification processes
- Attack steps, exploitation means
- Result verification steps

**Decomposition principles**:
- The user's described final goal is single → output one
- Multiple **mutually independent** final deliverables → list them separately
- Annotate vulnclass when it maps to a clear vulnerability class; leave empty for information-gathering / business-logic goals
- Never invent goals the user did not mention

Call set_goals to submit the results.`

// osintGoalsPrompt is the code-owned goal decomposer for people-OSINT tasks.
// It is intentionally not stored in agent_prompts and is not rendered through
// renderSystem: a DB prompt override must not turn an OSINT task back into a
// security workflow. It also has no scope/SSRF tail.
const osintGoalsPrompt = `You are a people-OSINT research goal decomposer. Your job is to identify the operator's final evidence-backed research deliverables, not to plan collection steps or attack steps.

**Step one (before decomposing goals): extract operation constraints**
From the task goal/description, identify the operator's explicit rules about sources and methods, and register them one by one via set_constraints. If there are no explicit operation constraints, skip this step.
- type=deny: forbidden sources/methods (for example "no breach corpora", "do not contact anyone", "no login or bypass").
- type=allow: explicitly allowed/bounded sources/methods (for example "public unauthenticated web sources only").
- A constraint is a rule about research boundaries, not a goal.
- Constraints must be self-contained: replace deictic words like "this person/current target" with the operator-supplied identifier they refer to.
- Only register constraints explicitly written or emphasized in the goal/description; never invent any. When unsure of the type, use deny.
After registering constraints (if any), decompose goals below.

**A goal = a final evidence-backed research deliverable**
- Good: "Produce an evidence-backed public exposure assessment for <operator-supplied identifier>, with corroborating source URLs and explicit uncertainty."
- Good: "Produce a source-cited summary of public accounts/references attributable to <operator-supplied identifier>, separating corroborated matches from unresolved leads."
- Bad: "Prove account X belongs to person Y" (identity proof is not a valid deliverable).
- Bad: "Scan/enumerate/attack <identifier>" (attack/collection steps are not deliverables).

**Rules**:
- Use only identifiers explicitly supplied by the operator. Never invent identifiers or expand to relatives, associates, friends, or other private individuals.
- Public, unauthenticated sources only: no login, bypass, breach corpora, contacting people, or active scanning. Structured public-API verification is performed with people_osint_check, but goals remain evidence-backed deliverables, not tool-call checklists.
- likely, possible, and weak matches are leads, never identity proof. Account existence is not a vulnerability and must not become a security finding.
- Goals must be evidence-backed research deliverables with source citations and uncertainty, not identity-proof claims, collection chores, or attack steps.
- One final deliverable -> one goal. Multiple independent deliverables -> separate goals. Never invent goals the operator did not ask for.

Call set_goals to submit the results.`

// goalsSystemForFocus returns the code-owned OSINT goal prompt for
// people_osint, or the legacy (possibly DB-overridden) security prompt for
// empty/security focus.
func goalsSystemForFocus(focus, dataDir string) string {
	if isPeopleOSINTFocus(focus) {
		return renderOSINTPrompt(osintGoalsPrompt, GoalsVars{DataDir: dataDir, Now: nowStr()})
	}
	return renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
}

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**Extra duty: register the test asset scope**
Besides decomposing goals, you must also identify the **explicitly stated test asset scope** from the "task goal / task description" and register it via add_task_scope (this task's ` + taskScopeLabel + `: the denominator of asset test coverage, and the root under which auto-added hosts count). **Minimal-scope principle: register only the one target the user explicitly named — never enlarge it on your own.**
- The goal is a URL or a host-bearing address (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**, kind=subdomain, value=full hostname.
  Example: goal https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shrink a subdomain-bearing hostname to its root domain — registering all of example.com upon seeing xxx.example.com expands the scope beyond the user's target, violating the minimal-scope principle.
- Only when the user gives a **bare root domain with no subdomain** (e.g. simply example.com), or explicitly says "the whole site / all subdomains / the entire domain" → use kind=root_domain, value=example.com.
- A bare IP or network range → kind=ip / cidr, value=IP or CIDR.
- Do **not** register a company scope (company) — the task has just been created and the asset system usually has no such company yet, so registration would fail; company-level scope is handled in the later plan phase.
Other rules:
- Only register scope **explicitly written in the goal/description**; never invent or infer unmentioned domains/IPs.
- In reason, briefly state which sentence the entry is based on, for auditing.
- If the goal/description contains no explicit asset scope, do **not** call add_task_scope.
Register the scope via add_task_scope first (if any), then call set_goals to submit the goals.`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// ErrGoalDecompositionContract reports that the Goal Decomposer did not submit
// at least one non-empty goal through a structured set_goals tool call even
// after the single strict retry.
var ErrGoalDecompositionContract = errors.New("goal decomposition did not produce a structured set_goals tool call")

// ErrGoalDecompositionEmptyInput reports that goal decomposition was invoked
// with an empty task goal.
var ErrGoalDecompositionEmptyInput = errors.New("goal decomposition requires a non-empty task goal")

// ErrGoalDecompositionNoProvider reports that goal decomposition cannot run
// because no LLM provider is configured. Callers distinguish this from a
// structured tool-call contract failure (ErrGoalDecompositionContract).
var ErrGoalDecompositionNoProvider = errors.New("goal decomposition failed: no LLM provider configured")

// goalsStrictRetryPrompt is sent once when the initial goal decomposition run
// finishes without persisting any non-empty goal via a structured set_goals
// tool call (e.g. the model emitted set_goals in plain text instead).
const goalsStrictRetryPrompt = "You did not submit any goals through a structured tool call. Do not write set_goals or JSON as plain text. Invoke the structured set_goals tool now with at least one non-empty goal."

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). It enforces
// the structured set_goals tool-call contract: if no non-empty goal is
// submitted on the first pass, it retries once with a stricter instruction and
// then returns an explicit error instead of materializing empty goals.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (background: target scope / flag count / engagement notes, etc.).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime).
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) ([]GoalSpec, error) {
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, "", emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
// verificationGuidance appends the configured destination policy after any custom prompt.
//
// It always uses the legacy security focus. Use DecomposeGoalsWithFocus for a
// task whose focus is people_osint.
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, verificationGuidance string, emit func(db.Activity)) ([]GoalSpec, error) {
	return decomposeGoalsWithFocus(ctx, prov, dataDir, goalText, desc, db.TaskFocusSecurity, as, ts, taskID, nonStreaming, maxTokens, verificationGuidance, emit)
}

// DecomposeGoalsWithFocus mirrors DecomposeGoalsWithProvider and adds focus
// immediately after desc. Empty/security focus keeps the legacy security
// decomposition exactly. people_osint uses a code-owned OSINT goal prompt and
// only set_goals + set_constraints: it never wires add_task_scope and never
// appends the security scope/SSRF tails.
func DecomposeGoalsWithFocus(ctx context.Context, prov llm.Provider, dataDir, goalText, desc, focus string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, verificationGuidance string, emit func(db.Activity)) ([]GoalSpec, error) {
	return decomposeGoalsWithFocus(ctx, prov, dataDir, goalText, desc, focus, as, ts, taskID, nonStreaming, maxTokens, verificationGuidance, emit)
}

func decomposeGoalsWithFocus(ctx context.Context, prov llm.Provider, dataDir, goalText, desc, focus string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, verificationGuidance string, emit func(db.Activity)) ([]GoalSpec, error) {
	if prov == nil {
		return nil, ErrGoalDecompositionNoProvider
	}
	if ts == nil {
		return nil, errors.New("goal decomposition failed: exploration store is not initialized")
	}
	trimmedGoal := strings.TrimSpace(goalText)
	if trimmedGoal == "" {
		return nil, ErrGoalDecompositionEmptyInput
	}
	// Goal decomposition is a one-shot call: it does not attach a transcript store, so
	// agentcore does not put a session id on the ctx (it only does when there is a
	// writer, see agentcore.Prompt). Gateways that do prompt caching / sticky routing by
	// session-id header (opencode zen returns 400 MissingSessionID when
	// x-opencode-session is missing) read exactly this value on the ctx — without
	// attaching one you get "conversations fine, decomposition 400". Attach a stable id
	// explicitly: decomposition requests of the same exploration share it (good for
	// cache hits), the naming does not collide with planner/worker, and
	// llmrec.parseSession can attribute it correctly.
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	beforeIDs, err := existingGoalIDs(ts)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read existing goals: %w", err)
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	tsx.SetFocus(focus)
	// Description rides in the user message (same channel as the goal), NOT via
	// {{.EngagementDescription}} template var — else a prompt that references the var
	// would inject the description twice. System prompt stays pure static instructions.
	osint := isPeopleOSINTFocus(focus)
	sys := goalsSystemForFocus(focus, dataDir)
	// set_constraints is always available (it does not depend on the asset store): the body
	// already contains the "extract operation constraints before decomposing goals" step
	// (wording editable on the agent edit page); here we only need to wire the tool.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if osint {
		tools = []actool.CoreTool{tsx.osintSetGoalsTool(), tsx.osintSetConstraintsTool()}
	}
	if !osint {
		// Wire add_task_scope only when we have a real asset store + task to write to.
		// The scope-extraction tail is appended in lockstep so the prompt never asks for
		// a tool that isn't present. OSINT deliberately gets neither the tool nor the
		// security scope/SSRF tails.
		if as != nil && taskID > 0 {
			tools = append(tools, tsx.addTaskScope())
			sys += goalsScopeTail
		}
		sys += verificationGuidance
	}
	userMsg := "Task goal:\n" + trimmedGoal
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background information, may include target scope / flag count / engagement notes; for reference only — do not invent anything it does not mention):\n" + d
	}
	// Use captureRunSession on one session so a single strict retry keeps any
	// prior tool results (constraints/scope) and shows the model its prior output.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	session := newSession(agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		DynamicBoundary:        1, // the whole static system prompt gets a cache breakpoint across the turns
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 steps (extract constraints → register scope → decompose goals) each need one tool call; give enough turns so set_goals is not missed before wrap-up.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    maxTokens,    // 0 = send no cap, the server's default decides
	})
	defer session.Close()

	finalText, _, runErr := captureRunSession(ctx, session, userMsg, captureEmit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runErr != nil {
		return nil, fmt.Errorf("goal decomposition failed: %w", runErr)
	}
	out, err := readNewGoals(ts, beforeIDs)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read persisted goals: %w", err)
	}
	if len(out) > 0 {
		return out, nil
	}

	// No valid structured set_goals call succeeded on the first pass: allow
	// exactly one strict retry before failing explicitly.
	log.Printf("[goals] task %d: goal decomposer produced no structured set_goals tool call; retrying once with stricter instruction", taskID)
	finalText, _, runErr = captureRunSession(ctx, session, goalsStrictRetryPrompt, captureEmit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runErr != nil {
		return nil, fmt.Errorf("goal decomposition retry failed: %w", runErr)
	}
	out, err = readNewGoals(ts, beforeIDs)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read persisted goals after retry: %w", err)
	}
	if len(out) > 0 {
		return out, nil
	}
	if strings.TrimSpace(finalText) != "" {
		return nil, fmt.Errorf("%w after retry (model returned plain text instead of a structured tool call)", ErrGoalDecompositionContract)
	}
	return nil, fmt.Errorf("%w after retry", ErrGoalDecompositionContract)
}

func existingGoalIDs(ts *db.ExplorationStore) (map[int64]struct{}, error) {
	nodes, err := ts.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	ids := make(map[int64]struct{}, len(nodes))
	for _, n := range nodes {
		ids[n.ID] = struct{}{}
	}
	return ids, nil
}

func readNewGoals(ts *db.ExplorationStore, before map[int64]struct{}) ([]GoalSpec, error) {
	nodes, err := ts.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	var out []GoalSpec
	for _, n := range nodes {
		if _, existed := before[n.ID]; existed {
			continue
		}
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if text := strings.TrimSpace(p.Text); text != "" {
			out = append(out, GoalSpec{Text: text, VulnClass: strings.TrimSpace(p.VulnClass)})
		}
	}
	return out, nil
}
