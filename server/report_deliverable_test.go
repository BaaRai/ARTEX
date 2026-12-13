package server

import (
	"net/http/httptest"
	"testing"
)

// Only an explicit 1/true asks for the deliverable; anything else keeps the
// plain report so existing callers are unaffected.
func TestDeliverableRequested(t *testing.T) {
	cases := map[string]bool{
		"/api/report":                      false,
		"/api/report?deliverable=0":        false,
		"/api/report?deliverable=yes":      false,
		"/api/report?deliverable=":         false,
		"/api/report?deliverable=1":        true,
		"/api/report?deliverable=true":     true,
		"/api/report?deliverable=TRUE":     true,
		"/api/report?task=7&deliverable=1": true,
	}
	for url, want := range cases {
		if got := deliverableRequested(httptest.NewRequest("GET", url, nil)); got != want {
			t.Errorf("%s: got %v want %v", url, got, want)
		}
	}
}
