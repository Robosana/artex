package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestCreatePeopleOSINTTaskFocus(t *testing.T) {
	g := newGateServer(t)
	payload := `{"description":"Alice Example, alice@example.com, username alice",
		"goal":"Identify publicly discoverable accounts and summarize corroborated exposure with source links and confidence",
		"task_focus":"people_osint","seed_first_intent":true,"coverage_enabled":true,
		"task_mode":"coverage","coverage_profile":"web_api","target_gate":true,"turbo":true}`
	code, body := g.do(t, "POST", "/api/tasks", payload)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create people_osint task: %d %v", code, body)
	}
	g.cleanupTask(t, id)

	if body["task_focus"] != "people_osint" || body["task_mode"] != "goal" ||
		body["coverage_enabled"] != false || body["target_gate"] != false || body["turbo"] != false {
		t.Fatalf("people_osint controls were not forced safe: %v", body)
	}
	if profile, _ := body["coverage_profile"].(string); profile != "" {
		t.Fatalf("coverage profile = %q, want empty", profile)
	}
	task, ok := g.m.Task(id)
	if !ok {
		t.Fatal("created task is missing from the runtime manager")
	}
	if task.TaskFocus != "people_osint" {
		t.Fatalf("runtime task focus = %q", task.TaskFocus)
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	stored, err := g.m.pg.GetTask(n)
	if err != nil || stored == nil {
		t.Fatalf("load stored task: %v", err)
	}
	if stored.TaskFocus != "people_osint" || stored.TaskMode != "goal" ||
		stored.CoverageEnabled || stored.TargetGate || stored.Turbo {
		t.Fatalf("stored people_osint controls = focus %q mode %q coverage %v gate %v turbo %v",
			stored.TaskFocus, stored.TaskMode, stored.CoverageEnabled, stored.TargetGate, stored.Turbo)
	}
}

func TestCreatePeopleOSINTTaskRejectsSecurityLinks(t *testing.T) {
	g := newGateServer(t)
	base := `"description":"Alice Example","goal":"Identify publicly discoverable accounts and summarize corroborated exposure","task_focus":"people_osint"`
	for _, tc := range []struct {
		name  string
		extra string
		want  string
	}{
		{name: "linked tasks", extra: `,"source_task_ids":[1]`, want: "linked tasks"},
		{name: "company scope", extra: `,"company_ids":[1]`, want: "company scopes"},
		{name: "intercept rules", extra: `,"intercept_rules":[{"action":"allow","kind":"exact_domain","pattern":"example.com","enabled":true}]`, want: "intercept rules"},
		{name: "credentials", extra: `,"credentials":[{"domain":"example.com","username":"alice","password":"secret"}]`, want: "test credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := g.do(t, "POST", "/api/tasks", "{"+base+tc.extra+"}")
			if code != 400 || !strings.Contains(fmt.Sprint(body["error"]), tc.want) {
				t.Fatalf("create with %s: %d %v, want 400 naming %q", tc.name, code, body, tc.want)
			}
		})
	}
}
