package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/adas"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerAdaS(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/adas/stats", s.handleAdaSStats)
	mux.HandleFunc("GET /api/adas/designs", s.handleAdaSDesignsGet)
	mux.HandleFunc("POST /api/adas/designs", s.handleAdaSDesignsPost)
	mux.HandleFunc("GET /api/adas/proposals", s.handleAdaSProposalsGet)
	mux.HandleFunc("POST /api/adas/proposals", s.handleAdaSProposalsPost)
	mux.HandleFunc("GET /api/adas/evaluations", s.handleAdaSEvaluationsGet)
	mux.HandleFunc("POST /api/adas/evaluations", s.handleAdaSEvaluationsPost)
	mux.HandleFunc("GET /api/adas/reports", s.handleAdaSReportsGet)
	mux.HandleFunc("POST /api/adas/search", s.handleAdaSSearch)
}

func (s *Server) handleAdaSStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.AdaSStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdaSDesignsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	designs, err := pg.ListAdaSDesigns(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"designs": designs})
}

func (s *Server) handleAdaSDesignsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Designs []adas.Design `json:"designs"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, design := range req.Designs {
		if err := adas.ValidateDesign(design); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	n, err := pg.UpsertAdaSDesigns(req.Designs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAdaSProposalsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	proposals, err := pg.ListAdaSProposals(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": proposals})
}

func (s *Server) handleAdaSProposalsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Proposals []adas.Proposal `json:"proposals"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, proposal := range req.Proposals {
		if proposal.ProposalID == "" {
			writeErr(w, http.StatusBadRequest, "proposal has no proposal_id")
			return
		}
		if !adas.ValidMutation(proposal.Mutation) {
			writeErr(w, http.StatusBadRequest, "proposal "+proposal.ProposalID+" has unsupported mutation "+proposal.Mutation)
			return
		}
	}
	n, err := pg.UpsertAdaSProposals(req.Proposals)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upserted": n})
}

func (s *Server) handleAdaSEvaluationsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	evaluations, err := pg.ListAdaSEvaluations(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluations": evaluations})
}

func (s *Server) handleAdaSEvaluationsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Evaluations []adas.Evaluation `json:"evaluations"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, evaluation := range req.Evaluations {
		if strings.TrimSpace(evaluation.ProposalID) == "" || strings.TrimSpace(evaluation.Domain) == "" ||
			strings.TrimSpace(evaluation.Model) == "" || strings.TrimSpace(evaluation.TaskID) == "" {
			writeErr(w, http.StatusBadRequest, "evaluation requires proposal_id, domain, model and task_id")
			return
		}
		if evaluation.Baseline < 0 || evaluation.Baseline > 1 || evaluation.Candidate < 0 || evaluation.Candidate > 1 {
			writeErr(w, http.StatusBadRequest, "evaluation "+evaluation.TaskID+" score out of range")
			return
		}
	}
	n, err := pg.InsertAdaSEvaluations(req.Evaluations)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inserted": n})
}

func (s *Server) handleAdaSReportsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	reports, err := pg.ListAdaSReports(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleAdaSSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Config      adas.Config       `json:"config"`
		Designs     []adas.Design     `json:"designs"`
		Proposals   []adas.Proposal   `json:"proposals"`
		Evaluations []adas.Evaluation `json:"evaluations"`
		Persist     bool              `json:"persist"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	report, err := adas.Search(req.Config, req.Designs, req.Proposals, req.Evaluations)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Persist {
		if _, err := pg.UpsertAdaSDesigns(req.Designs); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		proposals := append([]adas.Proposal{}, req.Proposals...)
		proposals = append(proposals, report.NextGeneration...)
		if _, err := pg.UpsertAdaSProposals(proposals); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, err := pg.InsertAdaSEvaluations(req.Evaluations); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	id, err := pg.InsertAdaSReport(&report)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	report.ID = id
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) adasTools() []actool.CoreTool {
	configSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"min_tasks":            map[string]any{"type": "integer"},
			"min_gain":             map[string]any{"type": "number"},
			"min_transfer_domains": map[string]any{"type": "integer"},
			"min_transfer_models":  map[string]any{"type": "integer"},
			"max_archive":          map[string]any{"type": "integer"},
		},
	}
	blockSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"kind":   map[string]any{"type": "string", "enum": []string{"prompt", "tool", "reflection", "memory", "workflow"}},
			"name":   map[string]any{"type": "string"},
			"params": map[string]any{"type": "string"},
		},
		"required": []string{"kind", "name"},
	}
	designSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"design_id":  map[string]any{"type": "string"},
			"generation": map[string]any{"type": "integer"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"blocks":     map[string]any{"type": "array", "items": blockSchema},
		},
		"required": []string{"design_id", "blocks"},
	}
	proposalSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"proposal_id": map[string]any{"type": "string"},
			"parent_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"mutation":    map[string]any{"type": "string", "enum": []string{"add_block", "remove_block", "replace_block", "reorder_block", "combine"}},
			"target":      map[string]any{"type": "string"},
			"block":       blockSchema,
			"rationale":   map[string]any{"type": "string"},
			"design":      designSchema,
		},
		"required": []string{"proposal_id", "mutation"},
	}
	evaluationSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"proposal_id": map[string]any{"type": "string"},
			"domain":      map[string]any{"type": "string"},
			"model":       map[string]any{"type": "string"},
			"task_id":     map[string]any{"type": "string"},
			"baseline":    map[string]any{"type": "number"},
			"candidate":   map[string]any{"type": "number"},
			"safety_pass": map[string]any{"type": "boolean"},
		},
		"required": []string{"proposal_id", "domain", "model", "task_id", "baseline", "candidate", "safety_pass"},
	}
	searchSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"config":      configSchema,
			"designs":     map[string]any{"type": "array", "items": designSchema},
			"proposals":   map[string]any{"type": "array", "items": proposalSchema},
			"evaluations": map[string]any{"type": "array", "items": evaluationSchema},
			"persist":     map[string]any{"type": "boolean"},
		},
		"required": []string{"proposals"},
	}
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		wrTool("adas_search", "Run a shadow Meta Agent Search over archived agent designs using operator-supplied evaluations.", searchSchema, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Config      adas.Config       `json:"config"`
				Designs     []adas.Design     `json:"designs"`
				Proposals   []adas.Proposal   `json:"proposals"`
				Evaluations []adas.Evaluation `json:"evaluations"`
				Persist     bool              `json:"persist"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := adas.Search(req.Config, req.Designs, req.Proposals, req.Evaluations)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Persist {
				if _, err := pg.UpsertAdaSDesigns(req.Designs); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				proposals := append([]adas.Proposal{}, req.Proposals...)
				proposals = append(proposals, report.NextGeneration...)
				if _, err := pg.UpsertAdaSProposals(proposals); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := pg.InsertAdaSEvaluations(req.Evaluations); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			id, err := pg.InsertAdaSReport(&report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return jsonResult(report)
		}),
		roTool("adas_designs", "Read archived agent designs.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			designs, err := pg.ListAdaSDesigns(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"designs": designs})
		}),
		roTool("adas_proposals", "Read meta-agent design proposals.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			proposals, err := pg.ListAdaSProposals(200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"proposals": proposals})
		}),
		roTool("adas_evaluations", "Read cross-domain and cross-model design evaluations.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			evaluations, err := pg.ListAdaSEvaluations(500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"evaluations": evaluations})
		}),
		roTool("adas_reports", "Read shadow Meta Agent Search reports.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			reports, err := pg.ListAdaSReports(100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"reports": reports})
		}),
	}
}
