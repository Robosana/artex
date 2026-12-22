package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// Endpoints are the public API roots used by a check. Tests point them at
// local servers; production uses DefaultEndpoints.
type Endpoints struct {
	GitHub     string
	GitLab     string
	Gravatar   string
	Keybase    string
	HackerNews string
	Reddit     string
}

// DefaultEndpoints are the documented public APIs.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		GitHub:     "https://api.github.com",
		GitLab:     "https://gitlab.com/api/v4",
		Gravatar:   "https://www.gravatar.com",
		Keybase:    "https://keybase.io",
		HackerNews: "https://hacker-news.firebaseio.com",
		Reddit:     "https://www.reddit.com",
	}
}

// Checker runs a check. Client must be set; the server supplies a guarded
// client, tests a local one. WebSearch is optional: when set, ARTEX's configured
// web-search backend supplies discovery leads that are verified through the
// structured sources. WebSearchSkip records why discovery is unavailable.
type Checker struct {
	Client           *http.Client
	Endpoints        Endpoints
	GitHubToken      string
	MaxCandidates    int
	MaxWebCandidates int
	WebSearch        WebSearchFunc
	WebSearchSkip    string
	WebSearchTimeout time.Duration
	// WebSearchMaxQueries bounds provider calls per check; zero uses all
	// generated queries (at most three).
	WebSearchMaxQueries int
	Now                 func() time.Time
}

// NewChecker returns a checker with production defaults.
func NewChecker(client *http.Client) *Checker {
	if client == nil {
		client = http.DefaultClient
	}
	return &Checker{
		Client:           client,
		Endpoints:        DefaultEndpoints(),
		MaxCandidates:    8,
		MaxWebCandidates: defaultWebSearchLeads,
		WebSearchTimeout: webSearchTimeout,
		Now:              time.Now,
	}
}

var errNotFound = errors.New("not found")

const maxResponseBytes = 1 << 20

func (c *Checker) getJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ARTEX-OSINT/1.0 (+https://github.com/BaaRai/ARTEX)")
	req.Header.Set("Accept", "application/json")
	if c.GitHubToken != "" && strings.HasPrefix(rawURL, strings.TrimRight(c.Endpoints.GitHub, "/")+"/") {
		req.Header.Set("Authorization", "Bearer "+c.GitHubToken)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	return notify.OneLine(notify.RedactTransportError(err), 160)
}

type sourceResult struct {
	name     string
	accounts []Account
	err      error
	skipped  string
}

// Check queries every source concurrently and returns a report. A failing
// source never fails the whole check: its status is recorded and the other
// sources still contribute.
func (c *Checker) Check(ctx context.Context, subject Subject) Report {
	subject = NormalizeSubject(subject)
	report := Report{
		Subject:   subject,
		Accounts:  []Account{},
		Sources:   []SourceStatus{},
		Warnings:  []string{"Matches come from public profiles and are not proof of identity. Confirm with the person before acting."},
		CheckedAt: c.Now().UTC(),
	}
	if err := ValidateSubject(subject); err != nil {
		report.Warnings = append(report.Warnings, err.Error())
		return report
	}
	candidates := candidateUsernames(subject)
	if c.MaxCandidates > 0 && len(candidates) > c.MaxCandidates {
		candidates = candidates[:c.MaxCandidates]
	}

	webStatus := SourceStatus{Source: webSearchSource}
	discovery := webDiscovery{bySource: map[string][]candidate{}}
	showWebStatus := false
	switch {
	case c.WebSearch != nil:
		showWebStatus = true
		webStatus.Status = "ok"
		discovery = c.discoverWeb(ctx, subject)
		if discovery.succeeded == 0 && discovery.failures > 0 {
			webStatus.Status = "error"
			webStatus.Message = safeError(discovery.err)
		} else {
			webStatus.Message = discovery.statusMessage()
			if discovery.failures > 0 {
				report.Warnings = append(report.Warnings, "Some web-search queries failed; results may be incomplete.")
			}
		}
		report.Warnings = append(report.Warnings, "ARTEX's configured web search was used for discovery; only profiles confirmed by public APIs are listed.")
	case c.WebSearchSkip != "":
		showWebStatus = true
		webStatus.Status = "skipped"
		webStatus.Message = c.WebSearchSkip
	}

	sources := []struct {
		name string
		run  func(context.Context, []candidate) ([]Account, error)
		skip string
	}{
		{name: "github", run: func(ctx context.Context, cand []candidate) ([]Account, error) {
			return c.github(ctx, subject, cand)
		}},
		{name: "gitlab", run: func(ctx context.Context, cand []candidate) ([]Account, error) {
			return c.gitlab(ctx, subject, cand)
		}},
		{name: "keybase", run: func(ctx context.Context, cand []candidate) ([]Account, error) {
			return c.keybase(ctx, subject, cand)
		}},
		{name: "hackernews", run: func(ctx context.Context, cand []candidate) ([]Account, error) {
			return c.hackerNews(ctx, subject, cand)
		}},
		{name: "reddit", run: func(ctx context.Context, cand []candidate) ([]Account, error) {
			return c.reddit(ctx, subject, cand)
		}},
		{name: "gravatar", run: func(ctx context.Context, _ []candidate) ([]Account, error) {
			return c.gravatar(ctx, subject)
		}, skip: skipReason(subject.Email == "", "no email supplied")},
	}

	results := make(chan sourceResult, len(sources))
	var wg sync.WaitGroup
	for _, src := range sources {
		sourceCandidates := mergeCandidates(candidates, discovery.bySource[src.name])
		if src.skip != "" {
			results <- sourceResult{name: src.name, skipped: src.skip}
			continue
		}
		wg.Add(1)
		go func(name string, run func(context.Context, []candidate) ([]Account, error), cand []candidate) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			accounts, err := run(sctx, cand)
			results <- sourceResult{name: name, accounts: accounts, err: err}
		}(src.name, src.run, sourceCandidates)
	}
	wg.Wait()
	close(results)

	for res := range results {
		status := SourceStatus{Source: res.name, Status: "ok", Found: len(res.accounts)}
		switch {
		case res.skipped != "":
			status.Status, status.Message = "skipped", res.skipped
		case res.err != nil:
			status.Status, status.Message = "error", safeError(res.err)
		}
		report.Sources = append(report.Sources, status)
		report.Accounts = append(report.Accounts, res.accounts...)
	}

	report.Accounts = dedupeAccounts(report.Accounts)
	crossLink(report.Accounts)
	for i := range report.Accounts {
		report.Accounts[i].Confidence = confidence(report.Accounts[i].Score)
	}
	sortAccounts(report.Accounts)

	if showWebStatus {
		for _, account := range report.Accounts {
			if hasEvidence(account.Evidence, webSearchEvidence) {
				webStatus.Found++
			}
		}
		report.Sources = append(report.Sources, webStatus)
	}
	sort.Slice(report.Sources, func(i, j int) bool { return report.Sources[i].Source < report.Sources[j].Source })

	if subject.Email == "" {
		report.Warnings = append(report.Warnings, "No email supplied; Gravatar and email search were skipped.")
	}
	if subject.Name == "" {
		report.Warnings = append(report.Warnings, "No name supplied; name matching was skipped.")
	}
	for _, src := range report.Sources {
		if src.Status == "error" {
			report.Warnings = append(report.Warnings, "Some sources could not be queried; results may be incomplete.")
			break
		}
	}
	if len(report.Accounts) == 0 {
		report.Warnings = append(report.Warnings, "No public accounts were found for the supplied identifiers.")
	} else {
		onlyWeak := true
		for _, a := range report.Accounts {
			if a.Confidence != ConfidenceWeak {
				onlyWeak = false
				break
			}
		}
		if onlyWeak {
			report.Warnings = append(report.Warnings, "Only weak matches were found; do not treat them as belonging to the person without confirmation.")
		}
	}
	return report
}

func skipReason(skip bool, reason string) string {
	if skip {
		return reason
	}
	return ""
}
