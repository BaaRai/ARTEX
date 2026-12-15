package server

import (
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// registerFindingAssertionRoutes exposes the A1 assertion contract. Approval
// and scope remain Web-UI-only; these routes inherit the same finding traffic
// access checks as bind/get, so an API client cannot cross task boundaries.
func registerFindingAssertionRoutes(mux *apiMux, s *Server) {
	base := "/api/exploration/findings/{id}/assertions"
	s.handle(mux, "GET "+base, perm.Authenticated, s.getFindingAssertions)
	s.handle(mux, "POST "+base, perm.Authenticated, s.putFindingAssertions)
}

func (s *Server) getFindingAssertions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	assertions, err := s.m.pg.ListFindingAssertions(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if assertions == nil {
		assertions = []db.FindingAssertion{}
	}
	writeJSON(w, 200, map[string]any{"assertions": assertions})
}

func (s *Server) putFindingAssertions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Assertions []db.FindingAssertionInput `json:"assertions"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if len(body.Assertions) > 64 {
		writeErr(w, 400, "too many assertions (max 64)")
		return
	}
	if err := s.m.pg.ReplaceFindingAssertions(r.Context(), id, body.Assertions); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	// A spec change resets results to pending. Recompute immediately so no
	// consumer ever sees a finding with a stale machine verdict; when no
	// assertions remain, ReplaceFindingAssertions already downgraded the verdict
	// in the same transaction and this is a no-op.
	if err := s.recomputeAssertionVerification(r.Context(), id); err != nil {
		writeErr(w, 500, "assertions saved, but verification recompute failed: "+err.Error())
		return
	}
	s.getFindingAssertions(w, r)
}
