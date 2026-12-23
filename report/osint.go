package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// OSINTInput bundles the graph data of a people-OSINT task. OSINT reports are
// about sourced research leads, not vulnerabilities, so they deliberately use
// facts and goals instead of findings and assets.
type OSINTInput struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	Facts       []*db.Node
	Goals       []*db.Node
	// PublicAPIFactIDs identifies facts whose provenance activity was verified
	// as a people_osint_check tool result. Only these are structured public-API
	// observations; other tool_output is contextual at best.
	PublicAPIFactIDs map[int64]bool
}

type osintFact struct {
	ID         int64
	Summary    string
	Detail     string
	Evidence   string
	Source     string
	Confidence string
	Provenance string
	Outcome    string
	CreatedAt  time.Time
}

func parseOSINTFact(n *db.Node) osintFact {
	var p struct {
		Summary    string `json:"summary"`
		Detail     string `json:"detail"`
		Evidence   string `json:"evidence"`
		Source     string `json:"source"`
		Confidence string `json:"confidence"`
		Provenance string `json:"provenance"`
		Outcome    string `json:"outcome"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return osintFact{
		ID:         n.ID,
		Summary:    strings.TrimSpace(p.Summary),
		Detail:     strings.TrimSpace(p.Detail),
		Evidence:   strings.TrimSpace(p.Evidence),
		Source:     strings.ToLower(strings.TrimSpace(p.Source)),
		Confidence: strings.ToLower(strings.TrimSpace(p.Confidence)),
		Provenance: strings.ToLower(strings.TrimSpace(p.Provenance)),
		Outcome:    strings.TrimSpace(p.Outcome),
		CreatedAt:  n.CreatedAt,
	}
}

// osintInline keeps operator/agent-controlled text on one report line and
// escapes leading Markdown heading/quote markers.
func osintInline(s string) string {
	return escapeHeadingMarkers(strings.Join(strings.Fields(s), " "))
}

func osintFactTitle(f osintFact) string {
	if f.Summary != "" {
		return headingName(f.Summary)
	}
	line, _, _ := strings.Cut(f.Detail, "\n")
	return headingName(line)
}

func writeOSINTFacts(b *strings.Builder, title string, facts []osintFact) {
	fmt.Fprintf(b, "### %s\n\n", title)
	if len(facts) == 0 {
		b.WriteString("_No entries recorded._\n\n")
		return
	}
	for i, f := range facts {
		if i > 0 {
			b.WriteString("---\n\n")
		}
		fmt.Fprintf(b, "#### %d. %s\n\n", i+1, osintFactTitle(f))
		if f.Summary != "" {
			fmt.Fprintf(b, "%s\n\n", escapeHeadingMarkers(f.Summary))
		}
		if f.Detail != "" && f.Detail != f.Summary {
			fmt.Fprintf(b, "%s\n\n", escapeHeadingMarkers(f.Detail))
		}
		var meta []string
		if f.Source != "" {
			meta = append(meta, "source: "+f.Source)
		}
		if f.Confidence != "" {
			meta = append(meta, "confidence: "+f.Confidence)
		}
		if f.Outcome != "" {
			meta = append(meta, "outcome: "+f.Outcome)
		}
		if !f.CreatedAt.IsZero() {
			meta = append(meta, "recorded: "+reportTime(f.CreatedAt))
		}
		if len(meta) > 0 {
			fmt.Fprintf(b, "- **%s**\n\n", strings.Join(meta, " · "))
		}
		if f.Evidence != "" {
			b.WriteString("**Verbatim evidence**\n\n")
			b.WriteString(fencedBlock(f.Evidence))
			b.WriteString("\n")
		}
	}
}

// OSINTMarkdown renders a people-OSINT deliverable. It keeps direct structured
// observations separate from contextual web claims, and every account match is
// explicitly framed as a lead rather than proof of identity.
func OSINTMarkdown(in OSINTInput) string {
	var b strings.Builder
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Unnamed task"
	}
	fmt.Fprintf(&b, "# People OSINT Report — %s\n\n", headingName(title))
	b.WriteString("> **Defensive research only.** Sources must be public and unauthenticated. ")
	b.WriteString("Account matches are research leads, not proof of identity; corroborate them independently before drawing conclusions.\n\n")
	fmt.Fprintf(&b, "- **Research objective**: %s\n", osintInline(nz(in.Goal, "(unspecified)")))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", reportTime(in.GeneratedAt))

	goals := make([]*db.Node, 0, len(in.Goals))
	for _, g := range in.Goals {
		if g != nil {
			goals = append(goals, g)
		}
	}
	sort.SliceStable(goals, func(i, j int) bool {
		rank := func(state string) int {
			switch state {
			case "open":
				return 0
			case "met":
				return 1
			case "abandoned":
				return 2
			default:
				return 3
			}
		}
		if ri, rj := rank(goals[i].State), rank(goals[j].State); ri != rj {
			return ri < rj
		}
		return goals[i].ID < goals[j].ID
	})
	b.WriteString("## Research goals\n\n")
	if len(goals) == 0 {
		b.WriteString("_No research goals recorded._\n\n")
	}
	for _, g := range goals {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(g.Payload, &p)
		text := strings.TrimSpace(p.Text)
		if text == "" {
			continue
		}
		marker := "[ ]"
		switch g.State {
		case "met":
			marker = "[x]"
		case "abandoned":
			marker = "[-]"
		}
		fmt.Fprintf(&b, "- %s %s (%s)\n", marker, osintInline(text), nz(g.State, "unknown"))
	}
	b.WriteString("\n")

	var structured, contextual []osintFact
	for _, n := range in.Facts {
		if n == nil || n.State != "confirmed" {
			continue
		}
		f := parseOSINTFact(n)
		if f.Summary == "" && f.Detail == "" {
			continue
		}
		if f.Source == "tool_output" && f.Confidence == "observed" &&
			f.Provenance == "recorded_activity" && in.PublicAPIFactIDs[f.ID] {
			structured = append(structured, f)
		} else {
			contextual = append(contextual, f)
		}
	}
	sortFacts := func(fs []osintFact) {
		sort.SliceStable(fs, func(i, j int) bool {
			if !fs[i].CreatedAt.Equal(fs[j].CreatedAt) {
				return fs[i].CreatedAt.Before(fs[j].CreatedAt)
			}
			return osintFactTitle(fs[i]) < osintFactTitle(fs[j])
		})
	}
	sortFacts(structured)
	sortFacts(contextual)

	b.WriteString("## Research leads\n\n")
	fmt.Fprintf(&b, "- Structured public-API observations: **%d**\n", len(structured))
	fmt.Fprintf(&b, "- Contextual leads and corroboration: **%d**\n\n", len(contextual))
	writeOSINTFacts(&b, "Structured public-API observations", structured)
	writeOSINTFacts(&b, "Contextual leads and corroboration", contextual)
	return b.String()
}
