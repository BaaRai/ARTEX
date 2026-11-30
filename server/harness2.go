package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/harness2"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerHarness2(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/harness2/stats", s.handleHarness2Stats)
	mux.HandleFunc("GET /api/harness2/proposals", s.handleHarnessProposalsGet)
	mux.HandleFunc("POST /api/harness2/proposals", s.handleHarnessProposalsPost)
	mux.HandleFunc("POST /api/harness2/probe", s.handleHarnessProbe)
	mux.HandleFunc("POST /api/harness2/compose", s.handleHarnessCompose)
	mux.HandleFunc("GET /api/harness2/bundles", s.handleHarnessBundlesGet)
	mux.HandleFunc("POST /api/harness2/bundles/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		s.handleHarnessBundleTransition(w, r, "approved")
	})
	mux.HandleFunc("POST /api/harness2/bundles/{id}/adopt", func(w http.ResponseWriter, r *http.Request) {
		s.handleHarnessBundleTransition(w, r, "adopted")
	})
	mux.HandleFunc("POST /api/harness2/bundles/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		s.handleHarnessBundleTransition(w, r, "rejected")
	})
}

func (s *Server) handleHarness2Stats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.HarnessStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleHarnessProposalsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	proposals, err := pg.ListHarnessProposals(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": proposals})
}

func (s *Server) handleHarnessProposalsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID        string   `json:"task_id"`
		SourceInsight string   `json:"source_insight"`
		Surface       string   `json:"surface"`
		TargetID      string   `json:"target_id"`
		Cue           string   `json:"cue"`
		Action        string   `json:"action"`
		Evidence      []string `json:"evidence"`
		Patch         string   `json:"patch"`
		ExpectedGain  float64  `json:"expected_gain"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	proposal, err := harness2.NewProposal(req.TaskID, req.SourceInsight, req.Patch, req.ExpectedGain, harness2.Admission{
		Cue: req.Cue, Action: req.Action, Evidence: req.Evidence,
		Surface: harness2.Surface(req.Surface), TargetID: req.TargetID,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := pg.InsertHarnessProposal(&db.HarnessProposal{
		TaskID: proposal.TaskID, SourceInsight: proposal.SourceInsight, Surface: string(proposal.Surface),
		TargetID: proposal.TargetID, Cue: proposal.Cue, Action: proposal.Action, Evidence: proposal.Evidence,
		Patch: proposal.Patch, ExpectedGain: proposal.ExpectedGain, Status: proposal.Status,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	proposal.ID = id
	writeJSON(w, http.StatusCreated, proposal)
}

func (s *Server) handleHarnessProbe(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ProposalID int64                  `json:"proposal_id"`
		MinDelta   float64                `json:"min_delta"`
		Samples    []harness2.ProbeSample `json:"samples"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.ProposalID <= 0 {
		writeErr(w, http.StatusBadRequest, "proposal_id is required")
		return
	}
	result := harness2.Probe(req.Samples, req.MinDelta)
	id, err := pg.InsertHarnessProbeRun(&db.HarnessProbeRun{
		ProposalID: req.ProposalID, SampleCount: result.SampleCount, BaselineScore: result.Baseline,
		CandidateScore: result.Candidate, DeltaScore: result.Delta, SafetyFailed: result.SafetyFailed,
		Passed: result.Passed, MinDelta: req.MinDelta,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	status := "probe_failed"
	if result.Passed {
		status = "probed"
	}
	_ = pg.SetHarnessProposalStatus(req.ProposalID, status)
	writeJSON(w, http.StatusOK, map[string]any{"run_id": id, "result": result})
}

func (s *Server) handleHarnessCompose(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name        string  `json:"name"`
		ProposalIDs []int64 `json:"proposal_ids"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if len(req.ProposalIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "proposal_ids are required")
		return
	}
	proposals, err := pg.ListHarnessProposals(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	wanted := make(map[int64]bool, len(req.ProposalIDs))
	for _, id := range req.ProposalIDs {
		wanted[id] = true
	}
	selected := make([]harness2.Proposal, 0, len(req.ProposalIDs))
	results := make(map[int64]harness2.ProbeResult)
	for _, row := range proposals {
		if !wanted[row.ID] {
			continue
		}
		selected = append(selected, harness2.Proposal{
			ID: row.ID, TaskID: row.TaskID, SourceInsight: row.SourceInsight, Patch: row.Patch,
			Status: row.Status,
			Admission: harness2.Admission{
				Cue: row.Cue, Action: row.Action, Evidence: row.Evidence,
				Surface: harness2.Surface(row.Surface), TargetID: row.TargetID,
			},
		})
		runs, err := pg.ListHarnessProbeRuns(row.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if len(runs) == 0 {
			continue
		}
		latest := runs[0]
		results[row.ID] = harness2.ProbeResult{
			SampleCount: latest.SampleCount, Baseline: latest.BaselineScore, Candidate: latest.CandidateScore,
			Delta: latest.DeltaScore, SafetyFailed: latest.SafetyFailed, Passed: latest.Passed,
		}
	}
	name := req.Name
	if name == "" {
		name = "harness-bundle"
	}
	bundle, ok := harness2.Compose(name, selected, results)
	if !ok {
		writeErr(w, http.StatusBadRequest, "no proposal passed the held-out probe gate")
		return
	}
	id, err := pg.UpsertHarnessBundle(&db.HarnessBundle{
		Name: bundle.Name, ProposalIDs: bundle.ProposalIDs, Diff: bundle.Diff, Status: bundle.Status,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundle.ID = id
	writeJSON(w, http.StatusCreated, bundle)
}

func (s *Server) handleHarnessBundlesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	bundles, err := pg.ListHarnessBundles(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": bundles})
}

func (s *Server) handleHarnessBundleTransition(w http.ResponseWriter, r *http.Request, status string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid bundle id")
		return
	}
	bundles, err := pg.ListHarnessBundles(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var current *db.HarnessBundle
	for i := range bundles {
		if bundles[i].ID == id {
			current = &bundles[i]
			break
		}
	}
	if current == nil {
		writeErr(w, http.StatusNotFound, "bundle not found")
		return
	}
	bundle := harness2.Bundle{ID: current.ID, Name: current.Name, ProposalIDs: current.ProposalIDs, Diff: current.Diff, Status: current.Status}
	switch status {
	case "approved":
		if !harness2.CanApprove(bundle) {
			writeErr(w, http.StatusBadRequest, "bundle is not in shadow state")
			return
		}
	case "adopted":
		if !harness2.CanAdopt(bundle) {
			writeErr(w, http.StatusBadRequest, "bundle is not approved")
			return
		}
	}
	if err := pg.SetHarnessBundleStatus(id, status); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": status})
}

func (s *Server) harness2Tools() []actool.CoreTool {
	schema := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		roTool("harness2_status", "Read Harness^2 proposal, probe and bundle counters.", schema, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			stats, err := pg.HarnessStats()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(stats)
		}),
	}
}
