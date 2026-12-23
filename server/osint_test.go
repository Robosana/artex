package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/osint"
)

func TestOSINTWebSearchConfigAvailability(t *testing.T) {
	cases := []struct {
		name        string
		server      *Server
		wantEnabled bool
		wantSkip    string
		wantErr     string
	}{
		{name: "no manager", server: &Server{}, wantSkip: "not configured"},
		{name: "disabled", server: &Server{m: &Manager{webSearchOn: false}}, wantSkip: "disabled"},
		{name: "ddgs", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs"}}, wantEnabled: true},
		{name: "brave missing key", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "brave-free"}}, wantSkip: "not fully configured"},
		{name: "brave", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "brave-free", braveKey: "key", webSearchProxy: "http://8.8.8.8:8080"}}, wantEnabled: true},
		{name: "socks5 proxy", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: "socks5://user:pass@8.8.8.8:1080"}}, wantEnabled: true},
		{name: "private proxy", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: "http://127.0.0.1:8080"}}, wantErr: "invalid or not allowed"},
		{name: "invalid proxy", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: "://bad"}}, wantErr: "invalid or not allowed"},
		{name: "unknown backend", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "unknown"}}, wantErr: "unsupported web search backend"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings, err := tc.server.osintWebSearchConfig(context.Background())
			if settings.Enabled != tc.wantEnabled {
				t.Fatalf("enabled = %v, want %v (settings=%+v err=%v)", settings.Enabled, tc.wantEnabled, settings, err)
			}
			if tc.wantSkip != "" && !strings.Contains(settings.SkipReason, tc.wantSkip) {
				t.Fatalf("skip = %q, want substring %q", settings.SkipReason, tc.wantSkip)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
			if tc.wantEnabled && settings.Config.KeenableTitle == "" {
				t.Fatal("Keenable title was not set")
			}
		})
	}
}

func TestValidateOSINTProxyDefaultPorts(t *testing.T) {
	s := &Server{allowLoopbackModels: true}
	guard := newModelURLGuard(s)
	cases := []struct {
		raw      string
		wantHost string
		wantTLS  string
	}{
		{raw: "http://127.0.0.1", wantHost: "127.0.0.1:80"},
		{raw: "https://127.0.0.1", wantHost: "127.0.0.1:443", wantTLS: "127.0.0.1"},
		{raw: "socks5://127.0.0.1", wantHost: "127.0.0.1:1080"},
	}
	for _, tc := range cases {
		got, tlsName, err := validateOSINTProxy(context.Background(), guard, tc.raw)
		if err != nil {
			t.Fatalf("validateOSINTProxy(%q): %v", tc.raw, err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host != tc.wantHost || tlsName != tc.wantTLS {
			t.Errorf("validateOSINTProxy(%q) = host %q, TLS name %q; want %q, %q", tc.raw, u.Host, tlsName, tc.wantHost, tc.wantTLS)
		}
	}
}

func TestOSINTWebSearchEnvironmentProxyHandling(t *testing.T) {
	original := osintProxyFromEnvironment
	t.Cleanup(func() { osintProxyFromEnvironment = original })

	osintProxyFromEnvironment = func(*url.URL) (*url.URL, error) {
		return nil, errors.New("malformed proxy")
	}
	keyless := &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs"}}
	if _, err := keyless.osintWebSearchConfig(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "environment proxy is invalid") {
		t.Fatalf("keyless malformed proxy err = %v, want fail-closed error", err)
	}

	osintProxyFromEnvironment = func(*url.URL) (*url.URL, error) {
		return &url.URL{Scheme: "https", Host: "proxy.example"}, nil
	}
	settings, err := keyless.osintWebSearchConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Config.Proxy != "https://proxy.example" || settings.ProxyTLSName != "proxy.example" {
		t.Fatalf("keyless environment proxy = %q, TLS name %q", settings.Config.Proxy, settings.ProxyTLSName)
	}

	credentialed := &Server{m: &Manager{webSearchOn: true, webSearchBackend: "brave-free", braveKey: "key"}}
	if _, err := credentialed.osintWebSearchConfig(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "environment proxy would override") {
		t.Fatalf("credentialed environment proxy err = %v, want explicit-proxy error", err)
	}
}

func TestCanonicalDeepSeekSearchEndpoint(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{raw: "https://api.deepseek.com/anthropic", want: "https://api.deepseek.com/anthropic", ok: true},
		{raw: "https://api.deepseek.com/anthropic/v1", want: "https://api.deepseek.com/anthropic", ok: true},
		{raw: "https://api.deepseek.com/anthropic/v1/messages", want: "https://api.deepseek.com/anthropic", ok: true},
		{raw: "http://api.deepseek.com/anthropic", ok: false},
		{raw: "https://api.deepseek.com.evil.example/anthropic", ok: false},
		{raw: "https://example.com/anthropic", ok: false},
		{raw: "https://api.deepseek.com:8443/anthropic", ok: false},
		{raw: "https://api.deepseek.com/v1", ok: false},
		{raw: "https://api.deepseek.com/anthropic?target=evil", ok: false},
		{raw: "https://user@api.deepseek.com/anthropic", ok: false},
	}
	for _, tc := range cases {
		got, ok := canonicalDeepSeekSearchEndpoint(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("canonicalDeepSeekSearchEndpoint(%q) = %q, %v; want %q, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSerializeOSINTWebSearchLimitsConcurrency(t *testing.T) {
	var mu sync.Mutex
	active, maxActive := 0, 0
	fn := func(context.Context, string, int) ([]osint.SearchResult, error) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		active--
		mu.Unlock()
		return nil, nil
	}
	wrapped := serializeOSINTWebSearch(fn)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = wrapped(context.Background(), "query", 1)
		}()
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("max concurrent provider calls = %d, want 1", maxActive)
	}
}

func TestSerializeOSINTWebSearchHonorsCancellation(t *testing.T) {
	osintWebSearchSemaphore <- struct{}{}
	defer func() { <-osintWebSearchSemaphore }()
	wrapped := serializeOSINTWebSearch(func(context.Context, string, int) ([]osint.SearchResult, error) {
		return nil, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := wrapped(ctx, "query", 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context deadline exceeded", err)
	}
}

func TestPeopleOSINTTaskAgentsDoNotGetDirectWebSearch(t *testing.T) {
	s := &Server{}
	if got := s.taskWebSearchFor(&Task{TaskFocus: "people_osint"}, "worker"); got.Enabled {
		t.Fatal("People OSINT worker received the direct web_search tool")
	}
	if got := s.taskWebSearchFor(&Task{TaskFocus: "people_osint"}, "planner"); got.Enabled {
		t.Fatal("People OSINT planner received the direct web_search tool")
	}
	if got := s.taskWebSearchFor(&Task{TaskFocus: "people_osint"}, "mainagent"); got.Enabled {
		t.Fatal("People OSINT main agent received the direct web_search tool")
	}
}

func TestPeopleOSINTCheckDeclaresNoTarget(t *testing.T) {
	input := []byte(`{"email":"alice@example.com","usernames":["alice"],"company":"Example"}`)
	if got := intercept.ExtractTargets(peopleOSINTCheckToolName, input); len(got) != 0 {
		t.Fatalf("people_osint_check declared network targets: %+v", got)
	}
}

func TestRunOSINTCheckRejectsInvalidSubject(t *testing.T) {
	s := &Server{}
	if _, err := s.runOSINTCheck(context.Background(), osint.Subject{}, true); err == nil {
		t.Fatal("empty subject was accepted")
	}
	if _, err := s.runOSINTCheck(context.Background(), osint.Subject{Email: "not-an-email"}, false); err == nil {
		t.Fatal("invalid email was accepted")
	}
}

func TestPeopleOSINTCheckToolRejectsBadInput(t *testing.T) {
	s := &Server{}
	tool := s.peopleOSINTCheckTool("Alice", "alice@example.com", "bad user", "not-an-email")
	if tool.Name() != peopleOSINTCheckToolName {
		t.Fatalf("tool name = %q, want %q", tool.Name(), peopleOSINTCheckToolName)
	}
	cases := []string{
		`{`,
		`{}`,
		`{"email":"not-an-email"}`,
		`{"usernames":["bad user"]}`,
		`{"name":"Alice","unknown":true}`,
	}
	for _, input := range cases {
		res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatalf("input %q: unexpected transport error: %v", input, err)
		}
		if !res.IsError {
			t.Errorf("input %q: expected a tool error, got %q", input, res.Flatten())
		}
	}
}

func TestOSINTSubjectProvenance(t *testing.T) {
	operator := []string{
		"Alice Example",
		"Research alice@example.com and @alice at Example Corp in Berlin",
	}
	valid := osint.Subject{
		Name: "Alice Example", Email: "alice@example.com", Usernames: []string{"alice"},
		Location: "Berlin", Company: "Example Corp",
	}
	if err := validateOSINTSubjectProvenance(valid, operator); err != nil {
		t.Fatalf("operator-supplied identifiers were rejected: %v", err)
	}
	invalid := []osint.Subject{
		{Name: "Bob Example"},
		{Email: "bob@example.com"},
		{Usernames: []string{"bob"}},
		{Location: "Paris"},
		{Company: "Other Corp"},
		// Substring attacks: these fragments occur inside operator-supplied
		// tokens but are not identifiers the operator supplied.
		{Name: "ice"},
		{Email: "ice@example.com"},
		{Usernames: []string{"ice"}},
		{Usernames: []string{"example.com"}},
		{Location: "Ber"},
		{Company: "xample"},
	}
	for _, subject := range invalid {
		if err := validateOSINTSubjectProvenance(subject, operator); err == nil {
			t.Errorf("non-operator identifier was accepted: %+v", subject)
		}
	}
	// An email's local part is not a separately supplied username.
	if err := validateOSINTSubjectProvenance(osint.Subject{Usernames: []string{"alice"}}, []string{"alice@example.com"}); err == nil {
		t.Fatal("email local part was accepted as an explicitly supplied username")
	}
}

func TestPeopleOSINTCheckToolRejectsNonOperatorIdentifiers(t *testing.T) {
	tool := (&Server{}).peopleOSINTCheckTool("Alice Example", "Research alice@example.com")
	res, err := tool.Call(context.Background(), json.RawMessage(`{"name":"Bob Example"}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "not explicitly supplied") {
		t.Fatalf("expected provenance rejection, got %q (isError=%v)", res.Flatten(), res.IsError)
	}
}
