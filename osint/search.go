package osint

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	webSearchSource       = "websearch"
	webSearchOrigin       = "search"
	webSearchEvidence     = "username discovered through ARTEX web search"
	webSearchResultLimit  = 10
	webSearchTimeout      = 25 * time.Second
	defaultWebSearchLeads = 6
)

// SearchResult is the subset of ARTEX's normalized web-search result that OSINT
// uses for discovery. Search results are leads only: they are never reported as
// accounts unless a structured public profile API confirms them.
type SearchResult struct {
	Title       string
	URL         string
	Description string
}

// WebSearchFunc runs one query through ARTEX's configured web-search backend.
type WebSearchFunc func(ctx context.Context, query string, limit int) ([]SearchResult, error)

type webDiscovery struct {
	bySource   map[string][]candidate
	results    int
	candidates int
	failures   int
	succeeded  int
	err        error
}

// webSearchQueries builds a small, bounded set of exact-match queries from the
// strongest supplied identifiers. Search providers receive only what the
// operator entered; no extra profile data is inferred for the query.
func webSearchQueries(s Subject) []string {
	queries := []string{}
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.Join(strings.Fields(raw), " ")
		raw = strings.ReplaceAll(raw, `"`, "")
		if raw == "" {
			return
		}
		q := `"` + raw + `"`
		if seen[q] {
			return
		}
		seen[q] = true
		queries = append(queries, q)
	}
	if s.Name != "" {
		add(s.Name)
	}
	if s.Email != "" {
		add(s.Email)
	}
	for i, username := range s.Usernames {
		if i >= 2 || (i == 1 && (s.Name != "" || s.Email != "")) {
			break
		}
		add(username)
	}
	return queries
}

// discoverWeb runs search queries sequentially so a single check cannot burst
// a provider. A failed query does not discard results from successful ones;
// the caller reports partial failures.
func (c *Checker) discoverWeb(ctx context.Context, subject Subject) webDiscovery {
	queries := webSearchQueries(subject)
	if c.WebSearchMaxQueries > 0 && len(queries) > c.WebSearchMaxQueries {
		queries = queries[:c.WebSearchMaxQueries]
	}
	out := webDiscovery{bySource: map[string][]candidate{}}
	if len(queries) == 0 {
		return out
	}
	type queryResult struct {
		results []SearchResult
		err     error
	}
	results := make([]queryResult, len(queries))
	timeout := c.WebSearchTimeout
	if timeout <= 0 {
		timeout = webSearchTimeout
	}
	for i, query := range queries {
		if err := ctx.Err(); err != nil {
			results[i].err = err
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, timeout)
		results[i].results, results[i].err = c.WebSearch(sctx, query, webSearchResultLimit)
		cancel()
	}

	// Aggregate every query outcome before applying the lead cap so a full
	// result set cannot hide later failures.
	for _, result := range results {
		if result.err != nil {
			out.failures++
			if out.err == nil {
				out.err = result.err
			}
			continue
		}
		out.succeeded++
		out.results += len(result.results)
	}

	maxLeads := c.MaxWebCandidates
	if maxLeads <= 0 {
		maxLeads = defaultWebSearchLeads
	}
	seenProfiles := map[string]bool{}
	seenUsernames := map[string]bool{}
	addProfile := func(source, username string) {
		username = strings.ToLower(strings.TrimSpace(username))
		if !usernameRe.MatchString(username) {
			return
		}
		isNewUsername := !seenUsernames[username]
		if isNewUsername && len(seenUsernames) >= maxLeads {
			return
		}
		addUser := func() {
			if !seenUsernames[username] {
				seenUsernames[username] = true
				out.candidates++
			}
		}
		if source == "" {
			// A username found on a non-API site is only a candidate. Check it
			// against the structured profile APIs before showing anything.
			added := false
			for _, name := range []string{"github", "gitlab", "keybase", "hackernews", "reddit"} {
				key := name + "|" + username
				if seenProfiles[key] {
					continue
				}
				seenProfiles[key] = true
				out.bySource[name] = append(out.bySource[name], candidate{Username: username, Origin: webSearchOrigin, FromSearch: true})
				added = true
			}
			if added {
				addUser()
			}
			return
		}
		key := source + "|" + username
		if seenProfiles[key] {
			return
		}
		seenProfiles[key] = true
		out.bySource[source] = append(out.bySource[source], candidate{Username: username, Origin: webSearchOrigin, FromSearch: true})
		addUser()
	}

	for _, result := range results {
		if result.err != nil {
			continue
		}
		for _, hit := range result.results {
			source, username, ok := profileFromSearchURL(hit.URL)
			if !ok {
				continue
			}
			addProfile(source, username)
			if out.candidates >= maxLeads {
				return out
			}
		}
	}
	return out
}

// profileFromSearchURL recognizes public profile URL shapes. An empty source
// means a username was found on a site without a structured verifier; the
// caller may check that username against the supported profile APIs.
func profileFromSearchURL(raw string) (source, username string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", "", false
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "https" && scheme != "http" {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 1 && parts[0] == "" {
		parts = nil
	}
	first := func() string {
		if len(parts) == 0 {
			return ""
		}
		return strings.ToLower(parts[0])
	}
	validUsername := func(name string) (string, bool) {
		name = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "@"))
		return name, usernameRe.MatchString(name)
	}

	switch host {
	case "github.com":
		if len(parts) != 1 || githubReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "github", name, ok
	case "gitlab.com":
		if len(parts) != 1 || gitlabReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "gitlab", name, ok
	case "keybase.io":
		if len(parts) != 1 || keybaseReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "keybase", name, ok
	case "news.ycombinator.com":
		if u.Path != "/user" {
			return "", "", false
		}
		name, ok := validUsername(u.Query().Get("id"))
		return "hackernews", name, ok
	case "reddit.com", "old.reddit.com", "new.reddit.com", "np.reddit.com":
		if len(parts) < 2 || (parts[0] != "user" && parts[0] != "u") {
			return "", "", false
		}
		name, ok := validUsername(parts[1])
		return "reddit", name, ok
	case "linkedin.com":
		if len(parts) < 2 || parts[0] != "in" {
			return "", "", false
		}
		name, ok := validUsername(parts[1])
		return "", name, ok
	case "twitter.com", "x.com":
		if len(parts) != 1 || twitterReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "", name, ok
	case "instagram.com":
		if len(parts) != 1 || instagramReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "", name, ok
	case "youtube.com":
		if len(parts) != 1 || !strings.HasPrefix(parts[0], "@") {
			return "", "", false
		}
		name, ok := validUsername(parts[0])
		return "", name, ok
	case "tiktok.com":
		if len(parts) != 1 || !strings.HasPrefix(parts[0], "@") {
			return "", "", false
		}
		name, ok := validUsername(parts[0])
		return "", name, ok
	case "medium.com":
		if len(parts) != 1 || !strings.HasPrefix(parts[0], "@") {
			return "", "", false
		}
		name, ok := validUsername(parts[0])
		return "", name, ok
	case "dev.to":
		if len(parts) != 1 || devToReserved[first()] {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "", name, ok
	case "about.me", "linktr.ee":
		if len(parts) != 1 {
			return "", "", false
		}
		name, ok := validUsername(first())
		return "", name, ok
	}
	return "", "", false
}

func mergeCandidates(base, extra []candidate) []candidate {
	index := map[string]int{}
	out := make([]candidate, 0, len(base)+len(extra))
	for _, list := range [][]candidate{base, extra} {
		for _, cand := range list {
			if i, ok := index[cand.Username]; ok {
				// Keep the stronger base origin for scoring, but preserve the
				// fact that search independently surfaced the same username.
				if cand.FromSearch {
					out[i].FromSearch = true
				}
				continue
			}
			index[cand.Username] = len(out)
			out = append(out, cand)
		}
	}
	return out
}

func hasEvidence(evidence []string, want string) bool {
	for _, item := range evidence {
		if item == want {
			return true
		}
	}
	return false
}

func (d webDiscovery) statusMessage() string {
	resultWord, candidateWord := "results", "usernames"
	if d.results == 1 {
		resultWord = "result"
	}
	if d.candidates == 1 {
		candidateWord = "username"
	}
	parts := []string{
		fmt.Sprintf("%d search %s", d.results, resultWord),
		fmt.Sprintf("%d candidate %s", d.candidates, candidateWord),
	}
	if d.failures > 0 {
		parts = append(parts, fmt.Sprintf("%d queries failed", d.failures))
	}
	return strings.Join(parts, "; ")
}

var githubReserved = map[string]bool{
	"about": true, "account": true, "apps": true, "blog": true, "collections": true,
	"contact": true, "customer-stories": true, "enterprise": true, "events": true,
	"explore": true, "features": true, "issues": true, "join": true, "login": true,
	"marketplace": true, "new": true, "notifications": true, "orgs": true,
	"organizations": true, "pricing": true, "pulls": true, "search": true,
	"security": true, "settings": true, "signup": true, "site": true,
	"sponsors": true, "topics": true, "trending": true, "users": true,
}

var gitlabReserved = map[string]bool{
	"-": true, "about": true, "admin": true, "dashboard": true, "explore": true,
	"groups": true, "help": true, "projects": true, "search": true, "users": true,
}

var keybaseReserved = map[string]bool{
	"about": true, "account": true, "blog": true, "docs": true, "download": true,
	"login": true, "popular": true, "search": true, "team": true,
}

var twitterReserved = map[string]bool{
	"about": true, "account": true, "compose": true, "explore": true, "hashtag": true,
	"home": true, "i": true, "intent": true, "login": true, "messages": true,
	"notifications": true, "search": true, "settings": true, "share": true,
	"signup": true, "tos": true, "privacy": true,
}

var instagramReserved = map[string]bool{
	"about": true, "accounts": true, "developer": true, "direct": true,
	"explore": true, "p": true, "reel": true, "reels": true, "stories": true,
}

var devToReserved = map[string]bool{
	"about": true, "api": true, "contact": true, "enter": true, "explore": true,
	"faq": true, "privacy": true, "search": true, "settings": true, "tags": true,
	"tos": true, "top": true,
}
