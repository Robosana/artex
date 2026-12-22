package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func osintToolNameSet(tools []actool.CoreTool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

func osintFakeTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: name,
		Schema:      map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func requireOSINTTools(t *testing.T, got map[string]bool, want ...string) {
	t.Helper()
	for _, name := range want {
		if !got[name] {
			t.Fatalf("missing required OSINT tool %q in %v", name, got)
		}
	}
}

func forbidOSINTTools(t *testing.T, got map[string]bool, forbidden ...string) {
	t.Helper()
	for _, name := range forbidden {
		if got[name] {
			t.Fatalf("forbidden tool %q leaked into OSINT tool set: %v", name, got)
		}
	}
}

func TestOSINTFocusSetters(t *testing.T) {
	planner := NewPlanner(nil, "m", t.TempDir(), nil, 0, 0)
	planner.SetFocus(db.TaskFocusPeopleOSINT)
	if planner.focus != db.TaskFocusPeopleOSINT {
		t.Fatalf("planner focus = %q", planner.focus)
	}
	worker := NewWorker(nil, "m", t.TempDir(), nil, 0, 0)
	worker.SetFocus(db.TaskFocusPeopleOSINT)
	if worker.focus != db.TaskFocusPeopleOSINT {
		t.Fatalf("worker focus = %q", worker.focus)
	}
	main := NewMainAgent(nil, "m", t.TempDir(), nil, 0, 0)
	main.SetFocus(db.TaskFocusPeopleOSINT)
	if main.focus != db.TaskFocusPeopleOSINT {
		t.Fatalf("main focus = %q", main.focus)
	}
}

func TestOSINTFocusPromptSelection(t *testing.T) {
	const goal = "Research the public footprint of operator-supplied example.com"

	securityPlanner := plannerSystemWithMode(goal, "/data", "/work", false)
	if got := plannerSystemForFocus("", goal, "/data", "/work", false); got != securityPlanner {
		t.Fatal("empty focus changed the security planner prompt")
	}
	if got := plannerSystemForFocus(db.TaskFocusSecurity, goal, "/data", "/work", false); got != securityPlanner {
		t.Fatal("security focus changed the security planner prompt")
	}
	planner := plannerSystemForFocus(db.TaskFocusPeopleOSINT, goal, "/data", "/work", false)
	for _, want := range []string{"people-OSINT", "Subject validation", "Discovery", "Corroboration", "Exposure assessment", "Synthesis", "people_osint_check", "web_search", "public, unauthenticated", "identity proof", "Account existence is not a vulnerability"} {
		if !strings.Contains(strings.ToLower(planner), strings.ToLower(want)) {
			t.Fatalf("OSINT planner prompt missing %q", want)
		}
	}
	if strings.Contains(planner, "penetration-testing system") || strings.Contains(planner, "authorized penetration") {
		t.Fatal("OSINT planner prompt leaked pentest language")
	}

	securityStatic, securityDynamic := workerSystemParts("", "", "/data", "/run")
	gotStatic, gotDynamic := workerSystemPartsForFocus("", "", "", "/data", "/run")
	if gotStatic != securityStatic || gotDynamic != securityDynamic {
		t.Fatal("empty focus changed the security worker prompt")
	}
	gotStatic, gotDynamic = workerSystemPartsForFocus(db.TaskFocusSecurity, "", "", "/data", "/run")
	if gotStatic != securityStatic || gotDynamic != securityDynamic {
		t.Fatal("security focus changed the security worker prompt")
	}
	worker := osintWorkerSystem("/data", "/run")
	for _, want := range []string{"people-OSINT", "source=tool_output", "third_party_intel", "inference", "verbatim", "people_osint_check", "web_search", "public, unauthenticated", "identity proof", "Account existence is not a vulnerability"} {
		if !strings.Contains(strings.ToLower(worker), strings.ToLower(want)) {
			t.Fatalf("OSINT worker prompt missing %q", want)
		}
	}

	securityMain := mainAgentSystem(goal, "/data", "/work")
	if got := mainAgentSystemForFocus("", goal, "/data", "/work"); got != securityMain {
		t.Fatal("empty focus changed the security main-agent prompt")
	}
	if got := mainAgentSystemForFocus(db.TaskFocusSecurity, goal, "/data", "/work"); got != securityMain {
		t.Fatal("security focus changed the security main-agent prompt")
	}
	main := mainAgentSystemForFocus(db.TaskFocusPeopleOSINT, goal, "/data", "/work")
	for _, want := range []string{"people-OSINT", "add_hint", "add_intent", "set_goals", "set_constraints", "people_osint_check", "web_search", "identity proof", "Account existence is not a vulnerability"} {
		if !strings.Contains(strings.ToLower(main), strings.ToLower(want)) {
			t.Fatalf("OSINT main-agent prompt missing %q", want)
		}
	}

	securityGoals := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: "/data", Now: nowStr()})
	if got := goalsSystemForFocus("", "/data"); got != securityGoals {
		t.Fatal("empty focus changed the security goals prompt")
	}
	if got := goalsSystemForFocus(db.TaskFocusSecurity, "/data"); got != securityGoals {
		t.Fatal("security focus changed the security goals prompt")
	}
	goals := goalsSystemForFocus(db.TaskFocusPeopleOSINT, "/data")
	for _, want := range []string{"people-OSINT", "evidence-backed research deliverables", "set_goals", "set_constraints", "identity proof", "public", "unauthenticated"} {
		if !strings.Contains(strings.ToLower(goals), strings.ToLower(want)) {
			t.Fatalf("OSINT goals prompt missing %q", want)
		}
	}
	for _, forbidden := range []string{"add_task_scope", "SSRF", "penetration-testing"} {
		if strings.Contains(goals, forbidden) {
			t.Fatalf("OSINT goals prompt leaked %q", forbidden)
		}
	}
}

func TestOSINTFocusPromptsAreCodeOwned(t *testing.T) {
	old := PromptOverride()
	SetPromptOverride(func(string) (string, bool) { return "DB OVERRIDE {{.Goal}}", true })
	t.Cleanup(func() { SetPromptOverride(old) })

	if got := plannerSystemForFocus(db.TaskFocusPeopleOSINT, "goal", "/data", "/work", false); strings.Contains(got, "DB OVERRIDE") {
		t.Fatal("OSINT planner prompt came from the DB override")
	}
	if got := workerSystemForFocusForTest(db.TaskFocusPeopleOSINT); strings.Contains(got, "DB OVERRIDE") {
		t.Fatal("OSINT worker prompt came from the DB override")
	}
	if got := mainAgentSystemForFocus(db.TaskFocusPeopleOSINT, "goal", "/data", "/work"); strings.Contains(got, "DB OVERRIDE") {
		t.Fatal("OSINT main-agent prompt came from the DB override")
	}
	if got := goalsSystemForFocus(db.TaskFocusPeopleOSINT, "/data"); strings.Contains(got, "DB OVERRIDE") {
		t.Fatal("OSINT goals prompt came from the DB override")
	}
	if got := plannerSystemForFocus(db.TaskFocusSecurity, "goal", "/data", "/work", false); !strings.Contains(got, "DB OVERRIDE") {
		t.Fatal("security planner no longer honors the DB prompt override")
	}
}

func workerSystemForFocusForTest(focus string) string {
	static, dynamic := workerSystemPartsForFocus(focus, "", "", "/data", "/run")
	return static + dynamic
}

func TestOSINTToolSetsExcludeSecurityTools(t *testing.T) {
	ts := NewToolSet(nil, "osint-test")

	planner := osintToolNameSet(ts.OSINTPlannerTools())
	requireOSINTTools(t, planner,
		"graph_overview", "list_facts", "node_detail", "expand_digest",
		"get_worker_output", "get_worker_trace", "search_all_worker_traces",
		"list_goals", "add_intent", "report_planning_wait",
		"list_planning_continuations", "prove_goal", "kill_work", "steer_work")
	forbidOSINTTools(t, planner,
		"network_access", "list_assets", "list_companies", "add_task_scope",
		"add_company_scope", "list_untested_assets", "insert_assets",
		"report_finding", "list_findings", "goal_met", "lease_status",
		"wait_for_lease", "knowledge_lookup", "Bash", "MultiEdit", "Glob", "Grep")

	worker := osintToolNameSet(ts.OSINTWorkerTools())
	requireOSINTTools(t, worker,
		"get_intent_context", "graph_overview", "list_facts", "node_detail",
		"record_fact", "search_all_worker_traces", "get_worker_trace", "task_brief")
	forbidOSINTTools(t, worker,
		"network_access", "insert_assets", "report_finding", "list_findings",
		"save_task_credential", "list_task_credentials", "ingest_bbot",
		"ingest_scan_output", "ingest_android_surface", "lease_status",
		"wait_for_lease", "list_assets", "Bash", "MultiEdit", "Glob", "Grep")

	main := osintToolNameSet(ts.OSINTMainAgentTools())
	requireOSINTTools(t, main,
		"graph_overview", "list_facts", "node_detail", "get_worker_output",
		"get_worker_trace", "search_all_worker_traces", "add_hint",
		"add_intent", "set_goals", "set_constraints")
	forbidOSINTTools(t, main,
		"network_access", "insert_assets", "report_finding", "list_findings",
		"add_task_scope", "add_company_scope", "list_assets", "list_untested_assets",
		"steer_work", "record_fact", "Bash", "MultiEdit", "Glob", "Grep")
}

func TestOSINTFocusSecurityToolsetsUnchanged(t *testing.T) {
	ts := NewToolSet(nil, "security-test")
	planner := osintToolNameSet(ts.PlannerTools())
	requireOSINTTools(t, planner, "network_access", "list_assets", "add_task_scope", "report_finding")
	worker := osintToolNameSet(ts.WorkerTools())
	requireOSINTTools(t, worker, "network_access", "insert_assets", "report_finding", "lease_status")
	main := osintToolNameSet(ts.MainAgentTools())
	requireOSINTTools(t, main, "network_access", "insert_assets", "report_finding", "add_task_scope", "steer_work")
}

func TestOSINTPostAugmentAllowlists(t *testing.T) {
	ts := NewToolSet(nil, "osint-test")
	extra := []actool.CoreTool{
		osintFakeTool("Bash"), osintFakeTool("MultiEdit"), osintFakeTool("Glob"),
		osintFakeTool("Grep"), osintFakeTool("insert_assets"),
		osintFakeTool("report_finding"), osintFakeTool("network_access"),
		osintFakeTool("mcp__demo__scanner"), osintFakeTool("Skill"),
		osintFakeTool("people_osint_check"), osintFakeTool("Read"),
		osintFakeTool("Write"), osintFakeTool("Edit"), osintFakeTool("LS"),
		osintFakeTool("sleep"), osintFakeTool("WebFetch"),
	}

	planner := osintToolNameSet(filterOSINTPlannerTools(append(append([]actool.CoreTool{}, ts.OSINTPlannerTools()...), extra...)))
	requireOSINTTools(t, planner, "graph_overview", "add_intent", "prove_goal", "Read", "Write", "Edit", "LS", "sleep")
	forbidOSINTTools(t, planner, "Bash", "MultiEdit", "Glob", "Grep", "insert_assets", "report_finding", "network_access", "mcp__demo__scanner", "Skill", "people_osint_check", "WebFetch")

	worker := osintToolNameSet(filterOSINTWorkerTools(append(append([]actool.CoreTool{}, ts.OSINTWorkerTools()...), extra...)))
	requireOSINTTools(t, worker, "get_intent_context", "record_fact", "task_brief", "people_osint_check", "Read", "Write", "Edit", "LS", "sleep")
	forbidOSINTTools(t, worker, "Bash", "MultiEdit", "Glob", "Grep", "insert_assets", "report_finding", "network_access", "mcp__demo__scanner", "Skill", "WebFetch")

	main := osintToolNameSet(filterOSINTMainAgentTools(append(append([]actool.CoreTool{}, ts.OSINTMainAgentTools()...), extra...)))
	requireOSINTTools(t, main, "graph_overview", "add_hint", "add_intent", "set_goals", "set_constraints")
	forbidOSINTTools(t, main, "Bash", "insert_assets", "report_finding", "network_access", "mcp__demo__scanner", "Skill", "people_osint_check", "Read", "WebFetch")
}

func TestOSINTDeferredInfoDropsMCPSkillsAndSecurityTails(t *testing.T) {
	def := DeferredInfo{
		DNSLogGuidance:           "dnslog",
		SSRFVerificationGuidance: "ssrf",
		FindingGuidance:          "finding",
		SkillIndex:               "skills",
		Deferred:                 []string{"mcp__demo__scanner"},
		GlobalNames:              []string{"mcp__demo__scanner"},
		Unlock:                   actool.NewUnlockSet("mcp__demo__scanner"),
	}
	got := osintDeferredInfo(def)
	if len(got.Deferred) != 0 || len(got.GlobalNames) != 0 || got.Unlock != nil ||
		got.DNSLogGuidance != "" || got.SSRFVerificationGuidance != "" ||
		got.FindingGuidance != "" || got.SkillIndex != "" {
		t.Fatalf("OSINT deferred info retained MCP/skill/security state: %+v", got)
	}
}

func TestOSINTGoalDecompositionUsesOnlyResearchTools(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{}
	prov.turns = append(prov.turns,
		toolCallTurn("tc_osint_1", "set_goals", `{"goals":[{"text":"Produce an evidence-backed public exposure assessment for example.com"}]}`),
		plainTextTurn("Done."),
	)
	got, err := DecomposeGoalsWithFocus(t.Context(), prov, t.TempDir(),
		"Research example.com", "public sources only", db.TaskFocusPeopleOSINT,
		&db.AssetStore{}, ts, 1, false, 0, "SSRF-VERIFICATION-GUIDANCE", nil)
	if err != nil {
		t.Fatalf("OSINT goal decomposition failed: %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0].Text, "evidence-backed") {
		t.Fatalf("unexpected OSINT goals: %+v", got)
	}
	if len(prov.reqs) == 0 {
		t.Fatal("provider was not called")
	}
	req := prov.reqs[0]
	tools := make(map[string]bool, len(req.Tools))
	for _, tool := range req.Tools {
		tools[tool.Name] = true
	}
	if len(tools) != 2 || !tools["set_goals"] || !tools["set_constraints"] {
		t.Fatalf("OSINT decomposer tools = %v, want only set_goals/set_constraints", tools)
	}
	system := strings.Join(req.System, "\n")
	if !strings.Contains(system, "people-OSINT research goal decomposer") {
		t.Fatal("OSINT decomposer did not use the code-owned OSINT prompt")
	}
	for _, forbidden := range []string{"add_task_scope", "SSRF-VERIFICATION-GUIDANCE", "goalsScopeTail"} {
		if strings.Contains(system, forbidden) {
			t.Fatalf("OSINT decomposer leaked %q", forbidden)
		}
	}
}

func TestOSINTWorkerAddExtraTool(t *testing.T) {
	w := NewWorker(nil, "m", t.TempDir(), nil, 0, 0)
	w.AddExtraTool(nil)
	if len(w.extraTools) != 0 {
		t.Fatal("nil extra tool was appended")
	}
	w.AddExtraTool(osintFakeTool("people_osint_check"))
	if len(w.extraTools) != 1 || w.extraTools[0].Name() != "people_osint_check" {
		t.Fatalf("people_osint_check extra tool not appended: %v", w.extraTools)
	}
	base := append(NewToolSet(nil, "osint-test").OSINTWorkerTools(), w.extraTools...)
	names := osintToolNameSet(filterOSINTWorkerTools(base))
	if !names["people_osint_check"] {
		t.Fatal("server-injected people_osint_check was filtered out")
	}
}
