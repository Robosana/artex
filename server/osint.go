package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/osint"
	actool "github.com/Autumn-27/norma/tool"
)

// People OSINT checks call several public APIs per request. Two concurrent
// checks keep the server from exhausting those APIs' anonymous rate limits; an
// operator can retry when both slots are busy.
var (
	osintHTTPClient = notify.NewGuardedClient(20 * time.Second)
	osintSemaphore  = make(chan struct{}, 2)
)

const (
	osintCheckTimeout          = 60 * time.Second
	osintDeepSeekSearchTimeout = 120 * time.Second
	osintDeepSeekCheckTimeout  = osintDeepSeekSearchTimeout + 30*time.Second
)

// osintWebSearchConfig adapts ARTEX's saved web-search settings to the one-off
// probe API. Discovery only uses the same backend, credentials and proxy the
// built-in web_search tool uses; no separate OSINT search provider exists.
func (s *Server) osintWebSearchConfig(_ context.Context) (actool.WebSearchConfig, bool, string, error) {
	cfg := actool.WebSearchConfig{KeenableTitle: agent.KeenableSearchTitle}
	if s == nil || s.m == nil {
		return cfg, false, "web search is not configured", nil
	}
	on, _, _, _, _, _ := s.m.WebSearch()
	if !on {
		return cfg, false, "web search is disabled in Settings", nil
	}
	opts := s.m.WebSearchOpts()
	opts.Backend = strings.ToLower(strings.TrimSpace(opts.Backend))
	if opts.Backend == "" {
		opts.Backend = defaultWebSearchBackend
	}
	cfg.Backend = opts.Backend
	cfg.BraveAPIKey = opts.BraveKey
	cfg.TavilyAPIKey = opts.TavilyKey
	cfg.KeenableAPIKey = opts.KeenableKey
	cfg.DeepSeekBaseURL = opts.DeepSeekBaseURL
	cfg.DeepSeekAPIKey = opts.DeepSeekAPIKey
	cfg.DeepSeekModel = opts.DeepSeekModel
	cfg.Proxy = opts.Proxy
	if !opts.Enabled {
		return cfg, false, "the selected web search backend is not fully configured", nil
	}

	switch opts.Backend {
	case "ddgs", "brave-free", "tavily", "keenable":
		// The saved settings are sufficient. Keyed backends were already
		// disabled by WebSearchOpts when their key is missing.
	case deepSeekWebSearchBackend:
		if strings.TrimSpace(opts.DeepSeekAPIKey) == "" || strings.TrimSpace(opts.DeepSeekModel) == "" {
			return cfg, false, "DeepSeek web search is not fully configured", nil
		}
		u, err := url.Parse(strings.TrimSpace(opts.DeepSeekBaseURL))
		scheme := ""
		if u != nil {
			scheme = strings.ToLower(u.Scheme)
		}
		if err != nil || u == nil || u.Host == "" || (scheme != "https" && scheme != "http") ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return cfg, false, "DeepSeek web search endpoint is invalid", nil
		}
	default:
		return cfg, false, "", fmt.Errorf("unsupported web search backend %q", opts.Backend)
	}

	// The proxy is saved operator configuration, just as it is for the built-in
	// web_search tool. Validate its syntax so a malformed value cannot silently
	// fall back to a direct connection, but keep supporting HTTP and SOCKS5.
	if raw := strings.TrimSpace(cfg.Proxy); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return cfg, false, "", fmt.Errorf("web search proxy is invalid")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5":
		default:
			return cfg, false, "", fmt.Errorf("web search proxy scheme is not supported")
		}
		cfg.Proxy = raw
	} else {
		cfg.Proxy = ""
	}
	return cfg, true, "", nil
}

func osintWebSearch(cfg actool.WebSearchConfig) osint.WebSearchFunc {
	return func(ctx context.Context, query string, limit int) ([]osint.SearchResult, error) {
		results, err := actool.WebSearchProbe(ctx, cfg, query, limit)
		if err != nil {
			return nil, err
		}
		out := make([]osint.SearchResult, 0, len(results))
		for _, result := range results {
			out = append(out, osint.SearchResult{
				Title:       result.Title,
				URL:         result.URL,
				Description: result.Description,
			})
		}
		return out, nil
	}
}

// osintCheck runs one public-account check. It is read-only: outbound requests
// go to the configured search backend and the documented public APIs in package
// osint, and the subject is never written to logs.
func (s *Server) osintCheck(w http.ResponseWriter, r *http.Request) {
	var subject osint.Subject
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&subject); err != nil {
		writeErr(w, http.StatusBadRequest, "request body is not valid JSON: "+err.Error())
		return
	}
	subject = osint.NormalizeSubject(subject)
	if err := osint.ValidateSubject(subject); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	select {
	case osintSemaphore <- struct{}{}:
		defer func() { <-osintSemaphore }()
	default:
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, "two OSINT checks are already running; try again shortly")
		return
	}

	searchCfg, searchEnabled, searchSkip, searchErr := s.osintWebSearchConfig(r.Context())
	checkTimeout := osintCheckTimeout
	if searchEnabled && searchCfg.Backend == deepSeekWebSearchBackend {
		checkTimeout = osintDeepSeekCheckTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	defer cancel()
	checker := osint.NewChecker(osintHTTPClient)
	checker.GitHubToken = strings.TrimSpace(os.Getenv("ARTEX_OSINT_GITHUB_TOKEN"))
	switch {
	case searchErr != nil:
		checker.WebSearch = func(context.Context, string, int) ([]osint.SearchResult, error) {
			return nil, searchErr
		}
	case searchEnabled:
		checker.WebSearch = osintWebSearch(searchCfg)
		if searchCfg.Backend == deepSeekWebSearchBackend {
			checker.WebSearchTimeout = osintDeepSeekSearchTimeout
		}
	default:
		checker.WebSearchSkip = searchSkip
	}
	report := checker.Check(ctx, subject)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, report)
}
