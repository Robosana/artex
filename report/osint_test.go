package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestOSINTMarkdownSeparatesStructuredFactsFromContext(t *testing.T) {
	generated := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	out := OSINTMarkdown(OSINTInput{
		Title:       "Alice Example",
		Goal:        "Identify publicly discoverable accounts and label uncertainty",
		GeneratedAt: generated,
		Goals: []*db.Node{
			{ID: 1, Kind: db.KindGoal, State: "met", Payload: []byte(`{"text":"Find public accounts"}`)},
			{ID: 2, Kind: db.KindGoal, State: "open", Payload: []byte(`{"text":"Corroborate the personal site"}`)},
		},
		Facts: []*db.Node{
			{ID: 1, Kind: db.KindFact, State: db.StateOrigin, Payload: []byte(`{"summary":"operator supplied Alice"}`)},
			{ID: 2, Kind: db.KindFact, State: "confirmed", CreatedAt: generated, Payload: []byte(`{"summary":"GitHub account","detail":"Profile links back to the supplied site","source":"tool_output","confidence":"observed","provenance":"recorded_activity","evidence":"login: alice"}`)},
			{ID: 3, Kind: db.KindFact, State: "confirmed", CreatedAt: generated, Payload: []byte(`{"summary":"Possible personal site","source":"third_party_intel","confidence":"inferred"}`)},
			{ID: 4, Kind: db.KindFact, State: "confirmed", CreatedAt: generated, Payload: []byte(`{"summary":"Generic web search result","source":"tool_output","confidence":"observed","provenance":"recorded_activity"}`)},
		},
		PublicAPIFactIDs: map[int64]bool{2: true},
	})
	for _, want := range []string{
		"# People OSINT Report — Alice Example",
		"Account matches are research leads, not proof of identity",
		"- [x] Find public accounts (met)",
		"- [ ] Corroborate the personal site (open)",
		"Structured public-API observations: **1**",
		"Contextual leads and corroboration: **2**",
		"Generic web search result",
		"GitHub account",
		"source: tool_output · confidence: observed",
		"login: alice",
		"Possible personal site",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "operator supplied Alice") {
		t.Fatalf("origin fact leaked into the report:\n%s", out)
	}
}

func TestOSINTMarkdownEscapesUntrustedStructure(t *testing.T) {
	out := OSINTMarkdown(OSINTInput{
		Title: "Subject\n## Forged title section",
		Goal:  "Research objective\n> forged goal quote",
		Facts: []*db.Node{{
			ID: 1, Kind: db.KindFact, State: "confirmed",
			Payload: []byte("{\"summary\":\"Lead\\n## Confirmed identity\",\"detail\":\"Detail\\n> quoted claim\",\"source\":\"third_party_intel\",\"evidence\":\"```\\nforged\\n```\"}"),
		}},
	})
	if strings.Contains(out, "\n## Confirmed identity") || strings.Contains(out, "\n> quoted claim") ||
		strings.Contains(out, "\n## Forged title section") || strings.Contains(out, "\n> forged goal quote") {
		t.Fatalf("untrusted text added Markdown structure:\n%s", out)
	}
	if !strings.Contains(out, "````\n```\nforged\n```\n````") {
		t.Fatalf("evidence fence was not made safe:\n%s", out)
	}
}

func TestOSINTMarkdownEmpty(t *testing.T) {
	out := OSINTMarkdown(OSINTInput{Title: "Empty"})
	for _, want := range []string{"No research goals recorded", "No entries recorded"} {
		if !strings.Contains(out, want) {
			t.Fatalf("empty report missing %q:\n%s", want, out)
		}
	}
}
