package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// PATCH /api/exploration/findings/{id} must reject an invalid field before it
// writes any field: a 400 that has already committed the status (and queued
// its status-change notification) leaves the caller believing nothing changed.
// The Manager has no database here, so any write panics; a request whose
// severity or report_state is invalid must be answered 400 without reaching it.
func TestPatchFindingValidatesEveryFieldBeforeWriting(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"valid status, bad severity", `{"status":"confirmed","severity":"bogus"}`},
		{"valid status, bad report_state", `{"status":"confirmed","report_state":"bogus"}`},
		{"valid report_state, bad severity", `{"report_state":"submitted","severity":"bogus"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{m: &Manager{}}
			req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/7", strings.NewReader(tc.body))
			req.SetPathValue("id", "7")
			rec := httptest.NewRecorder()
			wrote := func() (wrote any) {
				defer func() { wrote = recover() }()
				s.patchFinding(rec, req)
				return nil
			}()
			if wrote != nil {
				t.Fatalf("handler wrote to the database before rejecting the invalid field: %v", fmt.Sprint(wrote))
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
