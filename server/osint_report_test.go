package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPeopleOSINTReportUsesResearchGraph(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("Alice Example", "Identify publicly discoverable accounts", db.TaskCreateOptions{
		TaskFocus: db.TaskFocusPeopleOSINT,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	apiActivity, err := task.Store.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: peopleOSINTCheckToolName, Summary: "public API account", Detail: "login: alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	webActivity, err := task.Store.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "web_search", Summary: "search result", Detail: "search snippet mentioning alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "GitHub account", "detail": "Profile links to the supplied personal site",
		"source": "tool_output", "confidence": "observed", "provenance": "recorded_activity",
		"provenance_activity_id": apiActivity, "evidence": "login: alice",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "Search-only lead", "source": "tool_output", "confidence": "observed",
		"provenance": "recorded_activity", "provenance_activity_id": webActivity,
		"evidence": "search snippet mentioning alice",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{
		"text": "Corroborate the personal site",
	}, 0, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	md := rec.Body.String()
	for _, want := range []string{
		"# People OSINT Report — Alice Example",
		"Account matches are research leads, not proof of identity",
		"Structured public-API observations: **1**",
		"Contextual leads and corroboration: **1**",
		"GitHub account",
		"Search-only lead",
		"source: tool_output · confidence: observed",
		"Corroborate the personal site",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("OSINT report missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "Penetration Test Report") {
		t.Fatalf("OSINT task received the security report:\n%s", md)
	}
}
