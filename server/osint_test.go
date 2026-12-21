package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
