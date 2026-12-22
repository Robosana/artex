package server

import (
	"bytes"
	"context"
	"encoding/json"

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
func (s *Server) peopleOSINTCheckTool() actool.CoreTool {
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
			"never invent identifiers or expand to other people.",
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
			report, err := s.runOSINTCheck(ctx, osint.Subject{
				Name:      input.Name,
				Email:     input.Email,
				Usernames: input.Usernames,
				Location:  input.Location,
				Company:   input.Company,
			}, discover)
			if err != nil {
				return actool.Errorf("people_osint_check: " + err.Error()), nil
			}
			return jsonResult(report)
		})
}
