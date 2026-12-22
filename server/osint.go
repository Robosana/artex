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
	osintHTTPClient         = notify.NewGuardedClient(20 * time.Second)
	osintSemaphore          = make(chan struct{}, 2)
	osintWebSearchSemaphore = make(chan struct{}, 1)
)

const (
	osintCheckTimeout          = 120 * time.Second
	osintDeepSeekSearchTimeout = 120 * time.Second
	osintDeepSeekCheckTimeout  = osintDeepSeekSearchTimeout + 30*time.Second
)

// canonicalDeepSeekSearchEndpoint accepts only the official HTTPS Anthropic
// endpoint. WebSearchProbe cannot enforce a redirect policy, so a custom host
// or plaintext endpoint must never receive the active profile's API key.
func canonicalDeepSeekSearchEndpoint(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || !strings.EqualFold(u.Scheme, "https") ||
		!strings.EqualFold(u.Hostname(), "api.deepseek.com") ||
		(u.Port() != "" && u.Port() != "443") || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false
	}
	switch strings.TrimRight(u.EscapedPath(), "/") {
	case "/anthropic", "/anthropic/v1", "/anthropic/v1/messages":
		return "https://api.deepseek.com/anthropic", true
	}
	return "", false
}

func osintSearchEndpoint(backend string) *url.URL {
	hosts := map[string]string{
		"ddgs":       "html.duckduckgo.com",
		"brave-free": "api.search.brave.com",
		"tavily":     "api.tavily.com",
		"keenable":   "api.keenable.ai",
		"deepseek":   "api.deepseek.com",
	}
	host := hosts[backend]
	if host == "" {
		return nil
	}
	return &url.URL{Scheme: "https", Host: host}
}

// validateOSINTProxy applies the same public-address guard used by the search
// settings probe. HTTP(S) proxies are pinned to the validated address; SOCKS5
// URLs are validated through an equivalent HTTP URL and then pinned by host.
// The returned TLS name, when set, must be used for SNI/certificate checks
// while dialing the pinned address.
func validateOSINTProxy(ctx context.Context, guard *modelURLGuard, raw string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" {
		return "", "", fmt.Errorf("invalid proxy URL")
	}
	normalizeOSINTProxyPort(u)
	switch strings.ToLower(u.Scheme) {
	case "http":
		pinned, err := guard.validateModelURL(ctx, u.String(), "proxy", true)
		if err != nil {
			return "", "", err
		}
		return pinned.String(), "", nil
	case "https":
		tlsName := u.Hostname()
		pinned, err := guard.validateModelURL(ctx, u.String(), "proxy", true)
		if err != nil {
			return "", "", err
		}
		return pinned.String(), tlsName, nil
	case "socks5":
		validationURL := *u
		validationURL.Scheme = "http"
		pinned, err := guard.validateModelURL(ctx, validationURL.String(), "proxy", true)
		if err != nil {
			return "", "", err
		}
		u.Host = pinned.Host
		return u.String(), "", nil
	default:
		return "", "", fmt.Errorf("unsupported proxy scheme")
	}
}

type osintWebSearchSettings struct {
	Config       actool.WebSearchConfig
	ProxyTLSName string
	Enabled      bool
	SkipReason   string
}

var osintProxyFromEnvironment = func(endpoint *url.URL) (*url.URL, error) {
	return http.ProxyFromEnvironment(&http.Request{URL: endpoint})
}

// osintWebSearchConfig adapts ARTEX's saved web-search settings to the one-off
// probe API. Discovery only uses the same backend, credentials and proxy the
// built-in web_search tool uses; no separate OSINT search provider exists.
func (s *Server) osintWebSearchConfig(ctx context.Context) (osintWebSearchSettings, error) {
	settings := osintWebSearchSettings{
		Config: actool.WebSearchConfig{KeenableTitle: agent.KeenableSearchTitle},
	}
	cfg := &settings.Config
	if s == nil || s.m == nil {
		settings.SkipReason = "web search is not configured"
		return settings, nil
	}
	on, _, _, _, _, _ := s.m.WebSearch()
	if !on {
		settings.SkipReason = "web search is disabled in Settings"
		return settings, nil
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
		settings.SkipReason = "the selected web search backend is not fully configured"
		return settings, nil
	}

	guard := newModelURLGuard(s)
	credentialed := opts.Backend == "brave-free" || opts.Backend == "tavily" ||
		(opts.Backend == "keenable" && strings.TrimSpace(opts.KeenableKey) != "")
	switch opts.Backend {
	case "ddgs", "brave-free", "tavily", "keenable":
		// The saved settings are sufficient. Keyed backends were already
		// disabled by WebSearchOpts when their key is missing.
	case deepSeekWebSearchBackend:
		if strings.TrimSpace(opts.DeepSeekAPIKey) == "" || strings.TrimSpace(opts.DeepSeekModel) == "" {
			settings.SkipReason = "DeepSeek web search is not fully configured"
			return settings, nil
		}
		endpoint, ok := canonicalDeepSeekSearchEndpoint(opts.DeepSeekBaseURL)
		if !ok {
			settings.SkipReason = "DeepSeek web search requires the official api.deepseek.com endpoint"
			return settings, nil
		}
		cfg.DeepSeekBaseURL = endpoint
		if _, err := guard.validateURL(ctx, endpoint, "endpoint"); err != nil {
			return settings, fmt.Errorf("web search endpoint is not allowed")
		}
		credentialed = true
	default:
		return settings, fmt.Errorf("unsupported web search backend %q", opts.Backend)
	}

	if raw := strings.TrimSpace(cfg.Proxy); raw != "" {
		proxy, tlsName, err := validateOSINTProxy(ctx, guard, raw)
		if err != nil {
			return settings, fmt.Errorf("web search proxy is invalid or not allowed")
		}
		cfg.Proxy = proxy
		settings.ProxyTLSName = tlsName
	} else {
		cfg.Proxy = ""
		if endpoint := osintSearchEndpoint(opts.Backend); endpoint != nil {
			via, proxyErr := osintProxyFromEnvironment(endpoint)
			if proxyErr != nil {
				return settings, fmt.Errorf("environment proxy is invalid; configure the search proxy explicitly")
			}
			if via != nil {
				if credentialed {
					// Credentialed probes must not silently use an
					// environment proxy; require an explicit, validated route.
					return settings, fmt.Errorf("an environment proxy would override direct search; configure the search proxy explicitly")
				}
				// Keyless backends keep the built-in tool's normal routing.
				// The loopback guard chains through this upstream and still
				// restricts redirects to the provider authority.
				cfg.Proxy = via.String()
				if strings.EqualFold(via.Scheme, "https") {
					settings.ProxyTLSName = via.Hostname()
				}
			}
		}
	}
	settings.Enabled = true
	return settings, nil
}

func osintWebSearch(settings osintWebSearchSettings) osint.WebSearchFunc {
	return osintWebSearchWithProbe(settings, actool.WebSearchProbe)
}

func osintWebSearchWithProbe(
	settings osintWebSearchSettings,
	probe func(context.Context, actool.WebSearchConfig, string, int) ([]actool.SearchResult, error),
) osint.WebSearchFunc {
	return func(ctx context.Context, query string, limit int) ([]osint.SearchResult, error) {
		// WebSearchProbe has no redirect hook. Run it through a loopback
		// CONNECT guard that only permits the selected provider authority, so
		// a redirect cannot forward API keys or the query to another origin.
		proxy, err := newOSINTSearchProxy(ctx, settings.Config.Backend, settings.Config.Proxy, settings.ProxyTLSName)
		if err != nil {
			return nil, err
		}
		defer proxy.Close()
		probeCfg := settings.Config
		probeCfg.Proxy = proxy.URL()
		results, err := probe(ctx, probeCfg, query, limit)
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

// serializeOSINTWebSearch bounds provider calls across concurrent checks. The
// semaphore is shared process-wide so two OSINT requests cannot burst a
// rate-limited or per-call-billed backend.
func serializeOSINTWebSearch(fn osint.WebSearchFunc) osint.WebSearchFunc {
	if fn == nil {
		return nil
	}
	return func(ctx context.Context, query string, limit int) ([]osint.SearchResult, error) {
		select {
		case osintWebSearchSemaphore <- struct{}{}:
			defer func() { <-osintWebSearchSemaphore }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return fn(ctx, query, limit)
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

	searchSettings, searchErr := s.osintWebSearchConfig(r.Context())
	checkTimeout := osintCheckTimeout
	if searchSettings.Enabled && searchSettings.Config.Backend == deepSeekWebSearchBackend {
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
	case searchSettings.Enabled:
		checker.WebSearch = serializeOSINTWebSearch(osintWebSearch(searchSettings))
		if searchSettings.Config.Backend == deepSeekWebSearchBackend {
			checker.WebSearchTimeout = osintDeepSeekSearchTimeout
			checker.WebSearchMaxQueries = 1
		}
	default:
		checker.WebSearchSkip = searchSettings.SkipReason
	}
	report := checker.Check(ctx, subject)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, report)
}
