package osint

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testEndpoints(srv *httptest.Server) Endpoints {
	return Endpoints{
		GitHub:     srv.URL + "/gh",
		GitLab:     srv.URL + "/gl",
		Gravatar:   srv.URL + "/gr",
		Keybase:    srv.URL + "/kb",
		HackerNews: srv.URL + "/hn",
		Reddit:     srv.URL + "/rd",
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFindsAndScoresAccounts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/gh/users/alice", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{
			"login": "alice", "name": "Alice Example", "email": "alice@example.com",
			"html_url": "https://github.com/alice", "avatar_url": "https://avatars.example/alice",
			"location": "Berlin", "company": "Example Inc", "blog": "https://alice.example",
		})
	})
	mux.HandleFunc("/gh/search/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"items": []any{}})
	})
	mux.HandleFunc("/gl/users", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("username") == "alice" {
			writeJSON(t, w, []any{map[string]any{
				"username": "alice", "name": "Alice Example", "web_url": "https://gitlab.com/alice",
				"location": "Berlin", "public_email": "alice@example.com",
			}})
			return
		}
		writeJSON(t, w, []any{})
	})
	mux.HandleFunc("/gr/", func(w http.ResponseWriter, r *http.Request) {
		hash := fmt.Sprintf("%x", md5.Sum([]byte("alice@example.com")))
		if r.URL.Path != "/gr/"+hash+".json" {
			http.NotFound(w, r)
			return
		}
		writeJSON(t, w, map[string]any{"entry": []any{map[string]any{
			"preferredUsername": "alice",
			"displayName":       "Alice Example",
			"profileUrl":        "https://gravatar.com/alice",
			"currentLocation":   "Berlin",
			"accounts":          []any{map[string]any{"service": "github", "url": "https://github.com/alice"}},
		}}})
	})
	mux.HandleFunc("/kb/_/api/1.0/user/lookup.json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("username") != "alice" {
			writeJSON(t, w, map[string]any{"them": nil})
			return
		}
		writeJSON(t, w, map[string]any{
			"status": map[string]any{"name": "OK"},
			"them": map[string]any{
				"basics":  map[string]any{"username": "alice"},
				"profile": map[string]any{"full_name": "Alice Example", "location": "Berlin"},
				"proofs_summary": map[string]any{"all": []any{
					map[string]any{"service_url": "https://github.com/alice", "proof_url": "https://keybase.io/alice/sig/1"},
				}},
			},
		})
	})
	mux.HandleFunc("/hn/v0/user/alice.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"id": "alice", "karma": 42, "about": "Alice"})
	})
	mux.HandleFunc("/rd/user/alice/about.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"data": map[string]any{
			"name": "alice", "icon_img": "https://reddit.example/alice.png",
			"subreddit": map[string]any{"public_description": "Alice on Reddit"},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	report := checker.Check(context.Background(), Subject{
		Name: "Alice Example", Email: "alice@example.com", Usernames: []string{"@alice"},
		Location: "Berlin", Company: "Example Inc",
	})

	if len(report.Accounts) != 6 {
		t.Fatalf("accounts = %d (%+v), want 6", len(report.Accounts), report.Accounts)
	}
	bySource := map[string]Account{}
	for _, a := range report.Accounts {
		bySource[a.Source] = a
	}
	github := bySource["github"]
	if github.Username != "alice" || github.Confidence != ConfidenceLikely {
		t.Fatalf("github = %+v", github)
	}
	if github.Score < 100 { // supplied username + name + location + company + cross-link
		t.Fatalf("github score = %d, want >= 100", github.Score)
	}
	if bySource["gitlab"].Confidence != ConfidenceLikely {
		t.Fatalf("gitlab = %+v", bySource["gitlab"])
	}
	if bySource["gravatar"].Confidence != ConfidenceLikely {
		t.Fatalf("gravatar = %+v", bySource["gravatar"])
	}
	if bySource["keybase"].Confidence != ConfidenceLikely {
		t.Fatalf("keybase = %+v", bySource["keybase"])
	}
	if bySource["hackernews"].Confidence != ConfidencePossible {
		t.Fatalf("hackernews = %+v", bySource["hackernews"])
	}
	if bySource["reddit"].Confidence != ConfidencePossible {
		t.Fatalf("reddit = %+v", bySource["reddit"])
	}
	for _, src := range report.Sources {
		if src.Status != "ok" {
			t.Fatalf("source %s status = %+v", src.Source, src)
		}
	}
}

func TestCheckWithoutEmailSkipsGravatar(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	report := checker.Check(context.Background(), Subject{Usernames: []string{"nobody"}})
	if len(report.Accounts) != 0 {
		t.Fatalf("accounts = %+v", report.Accounts)
	}
	found := false
	for _, src := range report.Sources {
		if src.Source == "gravatar" && src.Status == "skipped" {
			found = true
		}
	}
	if !found {
		t.Fatalf("gravatar status = %+v, want skipped", report.Sources)
	}
	joined := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joined, "No email supplied") || !strings.Contains(joined, "No public accounts") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
}

func TestCheckSourceErrorDoesNotFailReport(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/gh/users/alice", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"login": "alice", "name": "Alice", "html_url": "https://github.com/alice"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	report := checker.Check(context.Background(), Subject{Usernames: []string{"alice"}})
	if len(report.Accounts) == 0 {
		t.Fatal("expected the GitHub account to survive other source failures")
	}
	errors := 0
	for _, src := range report.Sources {
		if src.Status == "error" {
			errors++
		}
	}
	if errors == 0 {
		t.Fatalf("sources = %+v, want at least one error", report.Sources)
	}
	if !strings.Contains(strings.Join(report.Warnings, "\n"), "incomplete") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
}

func TestValidateSubject(t *testing.T) {
	cases := []struct {
		subject Subject
		want    string
	}{
		{Subject{}, "provide a name"},
		{Subject{Email: "not-an-email"}, "invalid email"},
		{Subject{Usernames: []string{"bad user"}}, "invalid username"},
		{Subject{Usernames: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"}}, "at most 10"},
	}
	for _, tc := range cases {
		err := ValidateSubject(NormalizeSubject(tc.subject))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.subject, err, tc.want)
		}
	}
	if err := ValidateSubject(NormalizeSubject(Subject{Email: "Alice@Example.com"})); err != nil {
		t.Fatalf("valid email refused: %v", err)
	}
}

func TestCandidateUsernames(t *testing.T) {
	got := candidateUsernames(NormalizeSubject(Subject{
		Name: "Alice Example", Email: "alice.example+news@example.com", Usernames: []string{"@alice"},
	}))
	want := []string{"alice", "alice.example", "aliceexample", "alice-example", "alice_example", "alice-example", "alice_example", "aliceexample"}
	// Duplicates are removed, and the provided username comes first.
	if len(got) == 0 || got[0].Username != "alice" || got[0].Origin != "provided" {
		t.Fatalf("candidates = %+v", got)
	}
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c.Username] {
			t.Fatalf("duplicate candidate %q in %+v", c.Username, got)
		}
		seen[c.Username] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("missing candidate %q in %+v", w, got)
		}
	}
}

func TestMatchName(t *testing.T) {
	if exact, _ := matchName("Alice Example", "alice example"); !exact {
		t.Fatal("case-insensitive exact match failed")
	}
	if _, partial := matchName("Alice Example", "Alice Example Jr"); !partial {
		t.Fatal("first/last partial match failed")
	}
	if exact, partial := matchName("Alice Example", "Bob Example"); exact || partial {
		t.Fatal("different names matched")
	}
}

func TestAccountJSONUsesFrontendFieldNames(t *testing.T) {
	body, err := json.Marshal(Account{Source: "github", URL: "https://github.com/alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"url":"https://github.com/alice"`) {
		t.Fatalf("account JSON = %s, want lowercase url field", body)
	}
}
