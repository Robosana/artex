// Package osint checks what public profile data and accounts are findable for
// a person. It uses documented, unauthenticated public APIs and, when enabled,
// ARTEX's configured web-search backend for discovery only. It does not log in,
// bypass access controls, scrape search engines itself or query breach corpora.
//
// Results are leads, not proof of identity. A username on one site is weak
// evidence; a match becomes "likely" only when independent attributes (a
// supplied email, a matching name, location, company, or a cross-link between
// profiles) corroborate it. Search snippets are never treated as confirmation.
// The report always carries that caveat.
package osint

import (
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Subject is what the operator knows about the person to check.
type Subject struct {
	Name      string   `json:"name,omitempty"`
	Email     string   `json:"email,omitempty"`
	Usernames []string `json:"usernames,omitempty"`
	Location  string   `json:"location,omitempty"`
	Company   string   `json:"company,omitempty"`
}

// Account is one public profile that may belong to the subject.
type Account struct {
	Source      string   `json:"source"`
	Username    string   `json:"username,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	URL         string   `json:"url"`
	AvatarURL   string   `json:"avatar_url,omitempty"`
	Bio         string   `json:"bio,omitempty"`
	Location    string   `json:"location,omitempty"`
	Company     string   `json:"company,omitempty"`
	Email       string   `json:"email,omitempty"`
	Links       []string `json:"links,omitempty"`
	Score       int      `json:"score"`
	Confidence  string   `json:"confidence"`
	Evidence    []string `json:"evidence"`
}

// SourceStatus says whether one public source was queried successfully.
type SourceStatus struct {
	Source  string `json:"source"`
	Status  string `json:"status"` // ok, error, skipped
	Message string `json:"message,omitempty"`
	Found   int    `json:"found"`
}

// Report is the result of one check.
type Report struct {
	Subject   Subject        `json:"subject"`
	Accounts  []Account      `json:"accounts"`
	Sources   []SourceStatus `json:"sources"`
	Warnings  []string       `json:"warnings"`
	CheckedAt time.Time      `json:"checked_at"`
}

const (
	ConfidenceLikely   = "likely"
	ConfidencePossible = "possible"
	ConfidenceWeak     = "weak"
)

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// NormalizeSubject trims fields, lowercases the email and usernames, and
// removes duplicate usernames. It does not validate them.
func NormalizeSubject(s Subject) Subject {
	s.Name = strings.TrimSpace(s.Name)
	s.Email = strings.ToLower(strings.TrimSpace(s.Email))
	s.Location = strings.TrimSpace(s.Location)
	s.Company = strings.TrimSpace(s.Company)
	seen := map[string]bool{}
	usernames := make([]string, 0, len(s.Usernames))
	for _, raw := range s.Usernames {
		u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "@"))
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		usernames = append(usernames, u)
	}
	s.Usernames = usernames
	return s
}

// ValidateSubject checks the bounds of a check. At least one identifier is
// required; the rest are optional corroborating attributes.
func ValidateSubject(s Subject) error {
	if s.Name == "" && s.Email == "" && len(s.Usernames) == 0 {
		return errNoIdentifier
	}
	if len(s.Name) > 200 || len(s.Location) > 200 || len(s.Company) > 200 {
		return errFieldTooLong
	}
	if s.Email != "" {
		addr, err := mail.ParseAddress(s.Email)
		if err != nil || addr.Address != s.Email {
			return errInvalidEmail
		}
	}
	if len(s.Usernames) > 10 {
		return errTooManyUsernames
	}
	for _, u := range s.Usernames {
		if !usernameRe.MatchString(u) {
			return &invalidUsernameError{username: u}
		}
	}
	return nil
}

type subjectError string

func (e subjectError) Error() string { return string(e) }

const (
	errNoIdentifier     = subjectError("provide a name, an email, or at least one username")
	errFieldTooLong     = subjectError("name, location and company must be at most 200 characters")
	errInvalidEmail     = subjectError("invalid email address")
	errTooManyUsernames = subjectError("at most 10 usernames can be checked")
)

type invalidUsernameError struct{ username string }

func (e *invalidUsernameError) Error() string {
	return "invalid username " + strconv.Quote(e.username) + ": use letters, digits, dot, dash or underscore"
}

type candidate struct {
	Username   string
	Origin     string // provided, email, name, search
	FromSearch bool   // also discovered through configured web search
}

// candidateUsernames builds the usernames worth probing. Provided usernames
// come first, then email-derived and name-derived variants, so a small cap
// still checks what the operator actually knows.
func candidateUsernames(s Subject) []candidate {
	seen := map[string]bool{}
	out := []candidate{}
	add := func(username, origin string) {
		u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
		if u == "" || seen[u] || !usernameRe.MatchString(u) {
			return
		}
		seen[u] = true
		out = append(out, candidate{Username: u, Origin: origin})
	}
	for _, u := range s.Usernames {
		add(u, "provided")
	}
	if s.Email != "" {
		local := strings.SplitN(s.Email, "@", 2)[0]
		local = strings.SplitN(local, "+", 2)[0]
		add(local, "email")
		add(strings.ReplaceAll(local, ".", ""), "email")
		add(strings.ReplaceAll(local, ".", "-"), "email")
		add(strings.ReplaceAll(local, ".", "_"), "email")
		add(strings.ReplaceAll(local, "_", "-"), "email")
		add(strings.ReplaceAll(local, "-", "_"), "email")
	}
	if parts := strings.Fields(normalizeName(s.Name)); len(parts) > 0 {
		first, last := parts[0], parts[len(parts)-1]
		add(first, "name")
		if len(parts) > 1 {
			add(first+last, "name")
			add(first+"."+last, "name")
			add(first+"_"+last, "name")
			add(first+"-"+last, "name")
			add(first[:1]+last, "name")
			add(last+first, "name")
		}
	}
	return out
}

func normalizeName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func matchName(want, got string) (exact, partial bool) {
	w, g := normalizeName(want), normalizeName(got)
	if w == "" || g == "" {
		return false, false
	}
	if w == g {
		return true, false
	}
	wt, gt := strings.Fields(w), strings.Fields(g)
	// Every token of the shorter name appears in the longer one: a profile
	// that adds a middle name, a suffix, or only lists part of the name.
	short, long := wt, gt
	if len(short) > len(long) {
		short, long = long, short
	}
	set := map[string]bool{}
	for _, token := range long {
		set[token] = true
	}
	all := len(short) > 0
	for _, token := range short {
		if !set[token] {
			all = false
			break
		}
	}
	if all {
		return false, true
	}
	return false, false
}

func matchField(want, got string) bool {
	w, g := normalizeName(want), normalizeName(got)
	if w == "" || g == "" {
		return false
	}
	return strings.Contains(w, g) || strings.Contains(g, w)
}

// score adds corroborating attributes to a base score and its evidence.
func (s Subject) score(base int, evidence []string, a Account) (int, []string) {
	score := base
	out := append([]string(nil), evidence...)
	if s.Email != "" && a.Email != "" && strings.EqualFold(s.Email, a.Email) {
		score += 70
		out = append(out, "public email matches the supplied address")
	}
	if exact, partial := matchName(s.Name, a.DisplayName); exact {
		score += 25
		out = append(out, "profile name matches the supplied name")
	} else if partial {
		score += 10
		out = append(out, "profile name partly matches the supplied name")
	}
	if matchField(s.Location, a.Location) {
		score += 10
		out = append(out, "profile location matches the supplied location")
	}
	if matchField(s.Company, a.Company) {
		score += 10
		out = append(out, "profile company matches the supplied company")
	}
	return score, out
}

func confidence(score int) string {
	switch {
	case score >= 70:
		return ConfidenceLikely
	case score >= 40:
		return ConfidencePossible
	default:
		return ConfidenceWeak
	}
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname()) + strings.TrimRight(u.Path, "/")
}

func dedupeAccounts(accounts []Account) []Account {
	out := make([]Account, 0, len(accounts))
	index := map[string]int{}
	for _, a := range accounts {
		key := a.Source + "|" + strings.ToLower(a.Username) + "|" + normalizeURL(a.URL)
		if i, ok := index[key]; ok {
			existing := &out[i]
			if a.Score > existing.Score {
				existing.Score = a.Score
			}
			existing.Evidence = mergeStrings(existing.Evidence, a.Evidence)
			existing.Links = mergeStrings(existing.Links, a.Links)
			if existing.DisplayName == "" {
				existing.DisplayName = a.DisplayName
			}
			if existing.AvatarURL == "" {
				existing.AvatarURL = a.AvatarURL
			}
			if existing.Email == "" {
				existing.Email = a.Email
			}
			continue
		}
		index[key] = len(out)
		out = append(out, a)
	}
	return out
}

// crossLink adds evidence when one profile links to another found profile.
func crossLink(accounts []Account) {
	linked := map[[2]int]bool{}
	bonus := map[int]int{}
	for i := range accounts {
		for j := range accounts {
			if i == j || linked[[2]int{i, j}] {
				continue
			}
			for _, link := range accounts[i].Links {
				if normalizeURL(link) == "" || normalizeURL(link) != normalizeURL(accounts[j].URL) {
					continue
				}
				if bonus[i] < 20 {
					accounts[i].Score += 15
					bonus[i] += 15
					accounts[i].Evidence = append(accounts[i].Evidence, "links to the "+accounts[j].Source+" profile")
				}
				if bonus[j] < 20 {
					accounts[j].Score += 10
					bonus[j] += 10
					accounts[j].Evidence = append(accounts[j].Evidence, "linked from the "+accounts[i].Source+" profile")
				}
				linked[[2]int{i, j}] = true
				break
			}
		}
	}
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sortAccounts(accounts []Account) {
	sort.SliceStable(accounts, func(i, j int) bool {
		if accounts[i].Score != accounts[j].Score {
			return accounts[i].Score > accounts[j].Score
		}
		if accounts[i].Source != accounts[j].Source {
			return accounts[i].Source < accounts[j].Source
		}
		return accounts[i].Username < accounts[j].Username
	})
}
