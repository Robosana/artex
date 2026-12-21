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
// client, tests a local one.
type Checker struct {
	Client        *http.Client
	Endpoints     Endpoints
	GitHubToken   string
	MaxCandidates int
	Now           func() time.Time
}

// NewChecker returns a checker with production defaults.
func NewChecker(client *http.Client) *Checker {
	if client == nil {
		client = http.DefaultClient
	}
	return &Checker{
		Client:        client,
		Endpoints:     DefaultEndpoints(),
		MaxCandidates: 8,
		Now:           time.Now,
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

	sources := []struct {
		name string
		run  func(context.Context) ([]Account, error)
		skip string
	}{
		{name: "github", run: func(ctx context.Context) ([]Account, error) { return c.github(ctx, subject, candidates) }},
		{name: "gitlab", run: func(ctx context.Context) ([]Account, error) { return c.gitlab(ctx, subject, candidates) }},
		{name: "keybase", run: func(ctx context.Context) ([]Account, error) { return c.keybase(ctx, subject, candidates) }},
		{name: "hackernews", run: func(ctx context.Context) ([]Account, error) { return c.hackerNews(ctx, subject, candidates) }},
		{name: "reddit", run: func(ctx context.Context) ([]Account, error) { return c.reddit(ctx, subject, candidates) }},
		{name: "gravatar", run: func(ctx context.Context) ([]Account, error) { return c.gravatar(ctx, subject) }, skip: skipReason(subject.Email == "", "no email supplied")},
	}

	results := make(chan sourceResult, len(sources))
	var wg sync.WaitGroup
	for _, src := range sources {
		if src.skip != "" {
			results <- sourceResult{name: src.name, skipped: src.skip}
			continue
		}
		wg.Add(1)
		go func(name string, run func(context.Context) ([]Account, error)) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			accounts, err := run(sctx)
			results <- sourceResult{name: name, accounts: accounts, err: err}
		}(src.name, src.run)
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
	sort.Slice(report.Sources, func(i, j int) bool { return report.Sources[i].Source < report.Sources[j].Source })

	report.Accounts = dedupeAccounts(report.Accounts)
	crossLink(report.Accounts)
	for i := range report.Accounts {
		report.Accounts[i].Confidence = confidence(report.Accounts[i].Score)
	}
	sortAccounts(report.Accounts)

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
