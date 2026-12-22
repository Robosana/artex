package osint

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebSearchQueries(t *testing.T) {
	cases := []struct {
		name    string
		subject Subject
		want    []string
	}{
		{
			name:    "name email and username",
			subject: Subject{Name: "Alice Example", Email: "alice@example.com", Usernames: []string{"alice", "second"}},
			want:    []string{`"Alice Example"`, `"alice@example.com"`, `"alice"`},
		},
		{
			name:    "username only",
			subject: Subject{Usernames: []string{"alice", "second", "third"}},
			want:    []string{`"alice"`, `"second"`},
		},
		{
			name:    "whitespace and quotes are normalized",
			subject: Subject{Name: "  Alice\n\"Example\"  "},
			want:    []string{`"Alice Example"`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := webSearchQueries(NormalizeSubject(tc.subject))
			if len(got) != len(tc.want) {
				t.Fatalf("queries = %q, want %q", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("queries = %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestProfileFromSearchURL(t *testing.T) {
	cases := []struct {
		raw    string
		source string
		user   string
		wantOK bool
	}{
		{raw: "https://github.com/Alice", source: "github", user: "alice", wantOK: true},
		{raw: "https://www.github.com/alice/", source: "github", user: "alice", wantOK: true},
		{raw: "https://github.com/features", wantOK: false},
		{raw: "https://github.com/alice/repo", wantOK: false},
		{raw: "https://gist.github.com/alice", wantOK: false},
		{raw: "https://gitlab.com/alice", source: "gitlab", user: "alice", wantOK: true},
		{raw: "https://keybase.io/alice", source: "keybase", user: "alice", wantOK: true},
		{raw: "https://news.ycombinator.com/user?id=Alice", source: "hackernews", user: "alice", wantOK: true},
		{raw: "https://www.reddit.com/user/Alice/", source: "reddit", user: "alice", wantOK: true},
		{raw: "https://old.reddit.com/u/alice/comments/1", source: "reddit", user: "alice", wantOK: true},
		{raw: "https://www.linkedin.com/in/alice-example/", user: "alice-example", wantOK: true},
		{raw: "https://x.com/alice", user: "alice", wantOK: true},
		{raw: "https://www.youtube.com/@Alice", user: "alice", wantOK: true},
		{raw: "https://example.com/alice", wantOK: false},
		{raw: "javascript:alert(1)", wantOK: false},
	}
	for _, tc := range cases {
		source, user, ok := profileFromSearchURL(tc.raw)
		if ok != tc.wantOK || source != tc.source || user != tc.user {
			t.Errorf("profileFromSearchURL(%q) = %q, %q, %v; want %q, %q, %v", tc.raw, source, user, ok, tc.source, tc.user, tc.wantOK)
		}
	}
}

func TestCheckUsesWebSearchOnlyAsDiscovery(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/gh/users/web-alice", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{
			"login": "web-alice", "name": "Alice Example", "html_url": "https://github.com/web-alice",
		})
	})
	mux.HandleFunc("/gh/search/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"items": []any{}})
	})
	var mu sync.Mutex
	var gitlabUsernames []string
	mux.HandleFunc("/gl/users", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gitlabUsernames = append(gitlabUsernames, r.URL.Query().Get("username"))
		mu.Unlock()
		writeJSON(t, w, []any{})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	var queries []string
	checker.WebSearch = func(_ context.Context, query string, limit int) ([]SearchResult, error) {
		queries = append(queries, query)
		if limit <= 0 {
			t.Errorf("limit = %d, want a positive bound", limit)
		}
		return []SearchResult{
			{Title: "Alice Example", URL: "https://github.com/web-alice", Description: "untrusted snippet"},
			{Title: "Unrelated", URL: "https://example.com/web-alice"},
		}, nil
	}
	report := checker.Check(context.Background(), Subject{Name: "Alice Example"})

	if len(queries) != 1 || queries[0] != `"Alice Example"` {
		t.Fatalf("queries = %q", queries)
	}
	if len(report.Accounts) != 1 {
		t.Fatalf("accounts = %+v, want only the API-verified GitHub profile", report.Accounts)
	}
	account := report.Accounts[0]
	if account.Source != "github" || account.Username != "web-alice" {
		t.Fatalf("account = %+v", account)
	}
	if !hasEvidence(account.Evidence, webSearchEvidence) {
		t.Fatalf("evidence = %v, want web-search discovery evidence", account.Evidence)
	}
	if account.Confidence != ConfidencePossible {
		t.Fatalf("confidence = %s (score %d), want possible", account.Confidence, account.Score)
	}
	for _, username := range gitlabUsernames {
		if username == "web-alice" {
			t.Fatal("GitHub-only discovery was unexpectedly queried against GitLab")
		}
	}
	var webStatus *SourceStatus
	for i := range report.Sources {
		if report.Sources[i].Source == webSearchSource {
			webStatus = &report.Sources[i]
		}
	}
	if webStatus == nil || webStatus.Status != "ok" || webStatus.Found != 1 {
		t.Fatalf("websearch status = %+v, want ok with one verified account", webStatus)
	}
	if !strings.Contains(webStatus.Message, "2 search results") || !strings.Contains(webStatus.Message, "1 candidate username") {
		t.Fatalf("websearch message = %q", webStatus.Message)
	}
}

func TestCheckWebSearchFailureDoesNotFailReport(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/gh/users/alice", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"login": "alice", "html_url": "https://github.com/alice"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	checker.WebSearch = func(context.Context, string, int) ([]SearchResult, error) {
		return nil, errors.New("search backend unavailable")
	}
	report := checker.Check(context.Background(), Subject{Usernames: []string{"alice"}})
	if len(report.Accounts) != 1 || report.Accounts[0].Source != "github" {
		t.Fatalf("accounts = %+v, want the direct GitHub result to survive", report.Accounts)
	}
	var status *SourceStatus
	for i := range report.Sources {
		if report.Sources[i].Source == webSearchSource {
			status = &report.Sources[i]
		}
	}
	if status == nil || status.Status != "error" {
		t.Fatalf("websearch status = %+v, want error", status)
	}
	if !strings.Contains(strings.Join(report.Warnings, "\n"), "incomplete") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
}

func TestCheckWebSearchSkippedStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	checker := NewChecker(srv.Client())
	checker.Endpoints = testEndpoints(srv)
	checker.WebSearchSkip = "web search is disabled in Settings"
	report := checker.Check(context.Background(), Subject{Usernames: []string{"alice"}})
	found := false
	for _, source := range report.Sources {
		if source.Source == webSearchSource && source.Status == "skipped" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sources = %+v, want websearch skipped", report.Sources)
	}
}

func TestWebSearchHonorsConfiguredTimeout(t *testing.T) {
	checker := NewChecker(nil)
	checker.WebSearchTimeout = 20 * time.Millisecond
	checker.WebSearch = func(ctx context.Context, _ string, _ int) ([]SearchResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	discovery := checker.discoverWeb(context.Background(), Subject{Usernames: []string{"alice"}})
	if discovery.failures != 1 || discovery.succeeded != 0 || !errors.Is(discovery.err, context.DeadlineExceeded) {
		t.Fatalf("discovery = %+v, want one deadline failure", discovery)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("discovery took %s, want the configured timeout", elapsed)
	}
}

func TestMergeCandidatesKeepsSearchAttribution(t *testing.T) {
	merged := mergeCandidates(
		[]candidate{{Username: "alice", Origin: "provided"}},
		[]candidate{{Username: "alice", Origin: webSearchOrigin, FromSearch: true}},
	)
	if len(merged) != 1 || merged[0].Origin != "provided" || !merged[0].FromSearch {
		t.Fatalf("merged = %+v, want base origin with search attribution", merged)
	}
	score, evidence := baseFor(merged[0])
	if score != 55 || !hasEvidence(evidence, webSearchEvidence) {
		t.Fatalf("baseFor(merged) = %d, %v; want 55 and search evidence", score, evidence)
	}

	merged = mergeCandidates(nil, []candidate{{Username: "alice", Origin: webSearchOrigin, FromSearch: true}})
	score, evidence = baseFor(merged[0])
	if score != 15 || !hasEvidence(evidence, webSearchEvidence) {
		t.Fatalf("baseFor(search-only) = %d, %v; want 15 and search evidence", score, evidence)
	}
}

func TestWebDiscoveryAggregatesFailuresAfterLeadCap(t *testing.T) {
	checker := NewChecker(nil)
	checker.MaxWebCandidates = 1
	checker.WebSearch = func(_ context.Context, query string, _ int) ([]SearchResult, error) {
		if strings.Contains(query, "alice@example.com") {
			return nil, errors.New("search failed")
		}
		return []SearchResult{{URL: "https://github.com/alice"}}, nil
	}
	discovery := checker.discoverWeb(context.Background(), Subject{Name: "Alice", Email: "alice@example.com"})
	if discovery.candidates != 1 || discovery.succeeded != 1 || discovery.failures != 1 {
		t.Fatalf("discovery = %+v, want one candidate, one success and one failure", discovery)
	}
	if discovery.results != 1 {
		t.Fatalf("results = %d, want the successful query's result counted", discovery.results)
	}
}

func TestWebSearchMaxQueries(t *testing.T) {
	checker := NewChecker(nil)
	checker.WebSearchMaxQueries = 1
	var queries []string
	checker.WebSearch = func(_ context.Context, query string, _ int) ([]SearchResult, error) {
		queries = append(queries, query)
		return nil, nil
	}
	checker.discoverWeb(context.Background(), Subject{Name: "Alice", Email: "alice@example.com"})
	if len(queries) != 1 || queries[0] != `"Alice"` {
		t.Fatalf("queries = %q, want only the strongest query", queries)
	}
}
