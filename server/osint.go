package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/osint"
)

// People OSINT checks call several public APIs per request. Two concurrent
// checks keep the server from exhausting those APIs' anonymous rate limits;
// an operator can retry when both slots are busy.
var (
	osintHTTPClient = notify.NewGuardedClient(20 * time.Second)
	osintSemaphore  = make(chan struct{}, 2)
)

// osintCheck runs one public-account check. It is read-only: the only
// outbound requests are to the documented public APIs in package osint, and
// the subject is never written to logs.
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

	checker := osint.NewChecker(osintHTTPClient)
	checker.GitHubToken = strings.TrimSpace(os.Getenv("ARTEX_OSINT_GITHUB_TOKEN"))
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	report := checker.Check(ctx, subject)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, report)
}
