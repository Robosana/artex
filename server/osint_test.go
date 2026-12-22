package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
		{name: "brave", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "brave-free", braveKey: "key"}}, wantEnabled: true},
		{name: "socks5 proxy", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: "socks5://user:pass@127.0.0.1:1080"}}, wantEnabled: true},
		{name: "invalid proxy", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: "://bad"}}, wantErr: "proxy is invalid"},
		{name: "unknown backend", server: &Server{m: &Manager{webSearchOn: true, webSearchBackend: "unknown"}}, wantErr: "unsupported web search backend"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, enabled, skip, err := tc.server.osintWebSearchConfig(context.Background())
			if enabled != tc.wantEnabled {
				t.Fatalf("enabled = %v, want %v (cfg=%+v skip=%q err=%v)", enabled, tc.wantEnabled, cfg, skip, err)
			}
			if tc.wantSkip != "" && !strings.Contains(skip, tc.wantSkip) {
				t.Fatalf("skip = %q, want substring %q", skip, tc.wantSkip)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
			if tc.wantEnabled && cfg.KeenableTitle == "" {
				t.Fatal("Keenable title was not set")
			}
		})
	}
}

func TestOSINTCheckRejectsBadRequests(t *testing.T) {
	s := &Server{}
	cases := []struct {
		body string
		want int
	}{
		{`{`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		{`{"email":"not-an-email"}`, http.StatusBadRequest},
		{`{"usernames":["bad user"]}`, http.StatusBadRequest},
		{`{"name":"Alice","unknown":true}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/osint/check", strings.NewReader(tc.body))
		s.osintCheck(w, r)
		if w.Code != tc.want {
			t.Errorf("body %q: code = %d, want %d (%s)", tc.body, w.Code, tc.want, w.Body.String())
		}
	}
}
