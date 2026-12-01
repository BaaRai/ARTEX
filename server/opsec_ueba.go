package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"

	ou "github.com/Autumn-27/artex/opsecueba"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerOpsecUeba(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/opsec/stats", s.handleOpsecStats)
	mux.HandleFunc("GET /api/opsec/signals", s.handleOpsecSignalsGet)
	mux.HandleFunc("POST /api/opsec/signals", s.handleOpsecSignalsPost)
	mux.HandleFunc("POST /api/opsec/assess", s.handleOpsecAssess)
	mux.HandleFunc("GET /api/opsec/assessments", s.handleOpsecAssessments)
	mux.HandleFunc("GET /api/opsec/canaries", s.handleOpsecCanariesGet)
	mux.HandleFunc("POST /api/opsec/canaries", s.handleOpsecCanariesPost)
	mux.HandleFunc("POST /api/opsec/canaries/revoke/{id}", s.handleOpsecCanaryRevoke)
	mux.HandleFunc("POST /api/opsec/canaries/check", s.handleOpsecCanaryCheck)
	mux.HandleFunc("GET /api/opsec/canary-hits", s.handleOpsecCanaryHits)
	mux.HandleFunc("GET /api/ueba/events", s.handleUEBAEventsGet)
	mux.HandleFunc("POST /api/ueba/events", s.handleUEBAEventsPost)
	mux.HandleFunc("POST /api/ueba/evaluate", s.handleUEBAEvaluate)
	mux.HandleFunc("GET /api/ueba/baselines", s.handleUEBABaselines)
	mux.HandleFunc("GET /api/ueba/anomalies", s.handleUEBAAnomalies)
	mux.HandleFunc("GET /api/ueba/incidents", s.handleUEBAIncidents)
	mux.HandleFunc("POST /api/ueba/incidents/{id}/resolve", s.handleUEBAIncidentResolve)
}

func (s *Server) handleOpsecStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.OpsecUebaStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleOpsecSignalsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	signals, err := pg.ListOpsecSignals(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signals": signals})
}

func (s *Server) handleOpsecSignalsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var signal ou.Signal
	if !decodeTI(w, r, &signal) {
		return
	}
	if err := signal.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := pg.InsertOpsecSignal(&signal)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	signal.ID = id
	writeJSON(w, http.StatusCreated, signal)
}

func (s *Server) handleOpsecAssess(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Signals []ou.Signal        `json:"signals"`
		Traffic []ou.TrafficSample `json:"traffic"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	for _, signal := range req.Signals {
		if err := signal.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	hits, err := pg.ListCanaryHits(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, signal := range req.Signals {
		if _, err := pg.InsertOpsecSignal(copySignal(signal)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	assessment := ou.Assess(req.Signals, req.Traffic, hits)
	if _, err := pg.InsertOpsecAssessment(&assessment); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, assessment)
}

func copySignal(s ou.Signal) *ou.Signal {
	copy := s
	copy.ID = 0
	return &copy
}

func (s *Server) handleOpsecAssessments(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	assessments, err := pg.ListOpsecAssessments(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assessments": assessments})
}

func (s *Server) handleOpsecCanariesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	canaries, err := pg.ListOpsecCanaries(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"canaries": canaries})
}

func (s *Server) handleOpsecCanariesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Tag      string `json:"tag"`
		Sequence int64  `json:"sequence"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	token := ou.Mint(opsecCanarySecret(), req.Tag, req.Sequence)
	id, err := pg.InsertOpsecCanary(&token)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	token.ID = id
	writeJSON(w, http.StatusCreated, token)
}

func opsecCanarySecret() string {
	if secret := os.Getenv("ARTEX_OPSEC_CANARY_SECRET"); secret != "" {
		return secret
	}
	return "artex-local-canary"
}

func (s *Server) handleOpsecCanaryRevoke(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid canary id")
		return
	}
	if err := pg.SetOpsecCanaryStatus(id, "revoked"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "revoked"})
}

func (s *Server) handleOpsecCanaryCheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Text     string `json:"text"`
		Source   string `json:"source"`
		Location string `json:"location"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Source == "" {
		req.Source = "manual"
	}
	canaries, err := pg.ActiveOpsecCanaries()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hits := ou.Check(req.Text, canaries, req.Source, req.Location)
	for _, hit := range hits {
		id, err := pg.InsertCanaryHit(&hit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		hit.ID = id
		_, _ = pg.InsertOpsecSignal(&ou.Signal{
			Source: "canary", Kind: "canary_hit", Severity: "critical", Actor: "opsec",
			Entity: hit.Tag, Target: hit.Location, Indicator: hit.Excerpt, At: hit.At,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func (s *Server) handleOpsecCanaryHits(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hits, err := pg.ListCanaryHits(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func (s *Server) handleUEBAEventsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	events, err := pg.ListUEBAEvents(r.URL.Query().Get("actor"), r.URL.Query().Get("entity"), 500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleUEBAEventsPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var event ou.BehaviorEvent
	if !decodeTI(w, r, &event) {
		return
	}
	if err := event.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := pg.InsertUEBAEvent(&event)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	event.ID = id
	writeJSON(w, http.StatusCreated, event)
}

func (s *Server) handleUEBAEvaluate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Actor  string `json:"actor"`
		Entity string `json:"entity"`
		Window int    `json:"window"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	anomalies, incidents, err := s.evaluateUEBA(pg, req.Actor, req.Entity, req.Window)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"anomalies": anomalies, "incidents": incidents})
}

func (s *Server) evaluateUEBA(pg interface {
	InsertUEBAEvent(*ou.BehaviorEvent) (int64, error)
	ListUEBAEvents(string, string, int) ([]ou.BehaviorEvent, error)
	UpsertUEBABaseline(*ou.Baseline) (int64, error)
	InsertUEBAAnomaly(*ou.Anomaly) (int64, error)
	UpsertUEBAIncident(*ou.Incident) (int64, error)
	ListOpsecAssessments(int) ([]ou.Assessment, error)
}, actor, entity string, window int) ([]ou.Anomaly, []ou.Incident, error) {
	events, err := pg.ListUEBAEvents(actor, entity, 1000)
	if err != nil {
		return nil, nil, err
	}
	if len(events) == 0 {
		return []ou.Anomaly{}, []ou.Incident{}, nil
	}
	if window <= 0 {
		window = max(3, len(events)/3)
	}
	if window >= len(events) {
		window = len(events) - 1
	}
	if window < 1 {
		window = 1
	}
	history := events[:len(events)-window]
	recent := events[len(events)-window:]
	baselines := ou.BuildBaseline(history)
	key := ou.BaselineKey(actor, entity)
	baseline, ok := baselines[key]
	if !ok {
		if len(baselines) == 1 {
			for _, value := range baselines {
				baseline = value
			}
		} else {
			return []ou.Anomaly{}, []ou.Incident{}, fmt.Errorf("no baseline for actor/entity")
		}
	}
	if _, err := pg.UpsertUEBABaseline(&baseline); err != nil {
		return nil, nil, err
	}
	anomalies := ou.Detect(baseline, recent)
	for i := range anomalies {
		if _, err := pg.InsertUEBAAnomaly(&anomalies[i]); err != nil {
			return nil, nil, err
		}
	}
	assessments, err := pg.ListOpsecAssessments(1)
	if err != nil {
		return nil, nil, err
	}
	assessment := ou.Assessment{}
	if len(assessments) > 0 {
		assessment = assessments[0]
	}
	incidents := ou.Correlate(anomalies, assessment)
	for i := range incidents {
		if _, err := pg.UpsertUEBAIncident(&incidents[i]); err != nil {
			return nil, nil, err
		}
	}
	return anomalies, incidents, nil
}

func (s *Server) handleUEBABaselines(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	baselines, err := pg.ListUEBABaselines(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"baselines": baselines})
}

func (s *Server) handleUEBAAnomalies(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	anomalies, err := pg.ListUEBAAnomalies(r.URL.Query().Get("actor"), r.URL.Query().Get("entity"), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"anomalies": anomalies})
}

func (s *Server) handleUEBAIncidents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	incidents, err := pg.ListUEBAIncidents(200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": incidents})
}

func (s *Server) handleUEBAIncidentResolve(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid incident id")
		return
	}
	if err := pg.SetUEBAIncidentStatus(id, "resolved"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "resolved"})
}

func (s *Server) opsecUebaTools() []actool.CoreTool {
	empty := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		roTool("opsec_posture", "Read the latest OPSEC assessment and feature counters.", empty, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			stats, err := pg.OpsecUebaStats()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			assessments, err := pg.ListOpsecAssessments(1)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			posture := map[string]any{"stats": stats, "assessment": ou.Assessment{}}
			if len(assessments) > 0 {
				posture["assessment"] = assessments[0]
			}
			return jsonResult(posture)
		}),
		wrTool("opsec_canary_check", "Check text for OPSEC canary tokens and record hits.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"text":     map[string]any{"type": "string"},
				"source":   map[string]any{"type": "string"},
				"location": map[string]any{"type": "string"},
			},
			"required": []string{"text"},
		}, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Text     string `json:"text"`
				Source   string `json:"source"`
				Location string `json:"location"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.Source == "" {
				req.Source = "agent"
			}
			canaries, err := pg.ActiveOpsecCanaries()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := ou.Check(req.Text, canaries, req.Source, req.Location)
			for _, hit := range hits {
				id, err := pg.InsertCanaryHit(&hit)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				hit.ID = id
				_, _ = pg.InsertOpsecSignal(&ou.Signal{
					Source: "canary", Kind: "canary_hit", Severity: "critical", Entity: hit.Tag,
					Target: hit.Location, Indicator: hit.Excerpt, At: hit.At,
				})
			}
			return jsonResult(map[string]any{"hits": hits})
		}),
		wrTool("ueba_evaluate", "Evaluate UEBA anomalies from stored behavior events.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"actor":  map[string]any{"type": "string"},
				"entity": map[string]any{"type": "string"},
				"window": map[string]any{"type": "integer"},
			},
			"required": []string{"actor", "entity"},
		}, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Actor  string `json:"actor"`
				Entity string `json:"entity"`
				Window int    `json:"window"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			anomalies, incidents, err := s.evaluateUEBA(pg, req.Actor, req.Entity, req.Window)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"anomalies": anomalies, "incidents": incidents})
		}),
		roTool("ueba_anomalies", "Read recent UEBA anomalies.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"actor":  map[string]any{"type": "string"},
				"entity": map[string]any{"type": "string"},
			},
		}, func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			var req struct {
				Actor  string `json:"actor"`
				Entity string `json:"entity"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			anomalies, err := pg.ListUEBAAnomalies(req.Actor, req.Entity, 100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"anomalies": anomalies})
		}),
	}
}

func parseWindow(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}
