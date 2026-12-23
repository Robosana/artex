package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/osint"
	actool "github.com/Autumn-27/norma/tool"
)

const peopleOSINTCheckToolName = "people_osint_check"

type peopleOSINTCheckInput struct {
	Name      string   `json:"name,omitempty"`
	Email     string   `json:"email,omitempty"`
	Usernames []string `json:"usernames,omitempty"`
	Location  string   `json:"location,omitempty"`
	Company   string   `json:"company,omitempty"`
	Discover  *bool    `json:"discover,omitempty"`
}

// peopleOSINTCheckTool exposes the existing public-source checker to a
// people-OSINT worker. It is injected per task (never globally), and its input
// is limited to operator-supplied subject identifiers: no URLs, endpoints,
// proxies, credentials, or arbitrary search queries.
func (s *Server) peopleOSINTCheckTool(operatorTexts ...string) actool.CoreTool {
	schema := objSchema(map[string]any{
		"name":      strParam("full name explicitly supplied by the operator"),
		"email":     strParam("email address explicitly supplied by the operator"),
		"usernames": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "known usernames explicitly supplied by the operator (maximum 10)"},
		"location":  strParam("optional location explicitly supplied by the operator"),
		"company":   strParam("optional company/employer explicitly supplied by the operator"),
		"discover":  map[string]any{"type": "boolean", "description": "use ARTEX's configured web search for discovery (default true); false checks only the structured public APIs"},
	})
	return roTool(peopleOSINTCheckToolName,
		"Check documented, unauthenticated public APIs for accounts matching operator-supplied identifiers. "+
			"When discover=true (default), ARTEX's configured web search is used only to discover candidate profile URLs; "+
			"raw search hits are never reported as accounts. Returns likely/possible/weak leads with source URLs and "+
			"corroborating evidence, not proof of identity. Use only identifiers explicitly supplied by the operator; "+
			"never invent identifiers or expand to other people. The server rejects any identifier not present "+
			"in the task subject/objective.",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var input peopleOSINTCheckInput
			dec := json.NewDecoder(bytes.NewReader(in))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&input); err != nil {
				return actool.Errorf("invalid people_osint_check input: " + err.Error()), nil
			}
			discover := true
			if input.Discover != nil {
				discover = *input.Discover
			}
			subject := osint.NormalizeSubject(osint.Subject{
				Name:      input.Name,
				Email:     input.Email,
				Usernames: input.Usernames,
				Location:  input.Location,
				Company:   input.Company,
			})
			if err := osint.ValidateSubject(subject); err != nil {
				return actool.Errorf("people_osint_check: " + err.Error()), nil
			}
			if err := validateOSINTSubjectProvenance(subject, operatorTexts); err != nil {
				return actool.Errorf("people_osint_check: " + err.Error()), nil
			}
			report, err := s.runOSINTCheck(ctx, subject, discover)
			if err != nil {
				return actool.Errorf("people_osint_check: " + err.Error()), nil
			}
			return jsonResult(report)
		})
}

var osintEmailTokenRE = regexp.MustCompile("(?i)[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\\.[a-z0-9-]+)+")

// osintMaskOperatorEmails removes email tokens before non-email identifier
// matching, so the local/domain parts of an email are not treated as separately
// supplied usernames or names. It returns the exact email tokens for email
// validation.
func osintMaskOperatorEmails(text string) (string, map[string]bool) {
	emails := make(map[string]bool)
	masked := osintEmailTokenRE.ReplaceAllStringFunc(text, func(token string) string {
		emails[strings.ToLower(token)] = true
		return strings.Repeat(" ", len(token))
	})
	return masked, emails
}

// osintContainsBounded reports whether value occurs as a complete token/phrase.
// extra lists additional characters that count as part of a token (used for
// username punctuation). This prevents substring matches such as "ice" in
// "alice@example.com" or "example.com" inside an email.
func osintContainsBounded(haystack, value, extra string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	re := regexp.MustCompile(`(?i)(^|[^` + extra + `])` + regexp.QuoteMeta(value) + `($|[^` + extra + `])`)
	return re.MatchString(haystack)
}

// validateOSINTSubjectProvenance is the server-side backstop for the prompt's
// "operator-supplied identifiers only" rule. The model may copy identifiers
// from the task subject/objective, but it cannot expand the research to a new
// person by inventing a name, email, username, location, or employer.
func validateOSINTSubjectProvenance(subject osint.Subject, operatorTexts []string) error {
	supplied := make([]string, 0, len(operatorTexts))
	for _, text := range operatorTexts {
		if text = strings.TrimSpace(text); text != "" {
			supplied = append(supplied, text)
		}
	}
	if len(supplied) == 0 {
		return fmt.Errorf("operator subject text is unavailable; refusing to check unverified identifiers")
	}
	masked, emails := osintMaskOperatorEmails(strings.Join(supplied, "\n"))
	masked = strings.Join(strings.Fields(masked), " ")
	fail := func(kind, value string) error {
		return fmt.Errorf("%s %q was not explicitly supplied in the task subject/objective; copy identifiers exactly instead of expanding to another person", kind, value)
	}
	checkPhrase := func(kind, value string) error {
		value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
		if value == "" {
			return nil
		}
		if !osintContainsBounded(masked, value, `\p{L}\p{N}`) {
			return fail(kind, value)
		}
		return nil
	}
	if err := checkPhrase("name", subject.Name); err != nil {
		return err
	}
	if subject.Email != "" && !emails[strings.ToLower(subject.Email)] {
		return fail("email", subject.Email)
	}
	for _, username := range subject.Usernames {
		if !osintContainsBounded(masked, username, `\p{L}\p{N}_.-`) {
			return fail("username", username)
		}
	}
	if err := checkPhrase("location", subject.Location); err != nil {
		return err
	}
	return checkPhrase("company", subject.Company)
}
