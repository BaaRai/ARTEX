package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// The detection API (issue #94). It sits behind the same authentication as the retest routes. The start route
// creates an engine run; read routes and delete work with the switch off; every start answers with the run, and an
// active run of either path is returned instead of a new one.

const maxDetectionNotes = 4000

func (s *Server) registerFindingDetections(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/detection/status", s.detectionStatus)
	mux.HandleFunc("POST /api/exploration/findings/{id}/detections", s.startFindingDetection)
	mux.HandleFunc("GET /api/exploration/findings/{id}/detections", s.listFindingDetections)
	mux.HandleFunc("GET /api/exploration/findings/{id}/detection-rules", s.listFindingDetectionRules)
	mux.HandleFunc("GET /api/exploration/detections/{id}", s.getFindingDetection)
	mux.HandleFunc("GET /api/exploration/detections/{id}/rules", s.listDetectionRuns)
	mux.HandleFunc("POST /api/exploration/detections/{id}/stop", s.stopFindingDetection)
	mux.HandleFunc("DELETE /api/exploration/detections/{id}", s.deleteFindingDetection)
}

// detectionStatus reports the switch, the concurrency, the profile a start would use (or why none resolves) and the
// queue counts. It returns no value from the environment and no path.
func (s *Server) detectionStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	e := s.det
	mode := "off"
	if e.enabled {
		mode = "on"
	}
	out := map[string]any{"mode": mode, "concurrency": e.concurrency}
	if id, err := e.resolveProfile(nil); err != nil {
		out["profile"] = map[string]any{"reason": "no usable LLM profile resolves for the engine"}
	} else if p, _ := pg.ProfileByID(id); p != nil {
		out["profile"] = map[string]any{"id": p.ID, "name": p.Name}
	} else {
		out["profile"] = map[string]any{"id": id}
	}
	pending, running, err := pg.DetectionQueueCounts(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out["queue"] = map[string]any{"pending": pending, "running": running}
	// The automatic trigger: the settings in force, the cap, and the number of automatic runs (in total and per
	// task; ?task_id= narrows the per-task list), so the cost of switching it on is visible.
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	if auto, err := s.detectionAutoStatus(r.Context(), taskID); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else {
		out["auto"] = auto
	}
	writeJSON(w, 200, out)
}

func (s *Server) startFindingDetection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
		// Path chooses who runs the detection: "engine" (default, server-run, no tools) or "agent" (the detector
		// conversation agent, issue 89).
		Path string `json:"path"`
	}
	if r.ContentLength != 0 && !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Path = strings.TrimSpace(req.Path)
	if req.Path == "" {
		req.Path = "engine"
	}
	if req.Path != "engine" && req.Path != "agent" {
		writeErr(w, 400, "path must be engine or agent")
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > maxDetectionNotes {
		writeErr(w, 400, "detection notes are limited to 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	e := s.det
	if !e.enabled {
		writeErr(w, 409, "detection is switched off on this server")
		return
	}
	if req.Path == "agent" {
		s.startDetectionAgent(w, r, f.ID, req.Notes)
		return
	}
	if code, msg := e.engineStartRefusal(f.TaskID); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	run, _, created, err := pg.CreateFindingDetection(r.Context(), db.CreateDetectionInput{FindingID: id, Path: "engine", Notes: req.Notes})
	var limit *db.DetectionLimitError
	switch {
	case errors.Is(err, db.ErrFindingNotFound):
		writeErr(w, 404, "finding not found")
		return
	case errors.As(err, &limit):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, db.ErrDetectionRunLimit), errors.Is(err, db.ErrDetectionArchiveActive):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
		e.notify()
	}
	writeJSON(w, code, run)
}

// engineStartRefusal is the check every start of an engine run passes, manual or automatic: a usable model
// profile that does not route through the traffic recording proxy. It returns the status and the text of the
// refusal, or 0 when the run may start.
func (e *detectionEngine) engineStartRefusal(taskID *int64) (int, string) {
	const noProfile = "no usable LLM profile resolves for the detection engine; set one or activate a profile"
	profile, err := e.resolveProfile(taskID)
	if err != nil {
		return 503, noProfile
	}
	_, cfg, ok := e.providerFor(profile)
	if !ok {
		return 503, noProfile
	}
	if proxyIsRecording(cfg.Proxy, e.recordingProxy()) {
		return 409, "the LLM profile routes through the traffic recording proxy and cannot be used for detection"
	}
	return 0, ""
}

func (s *Server) detectionFindingID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return 0, false
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return 0, false
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return 0, false
	}
	return id, true
}

func (s *Server) listFindingDetections(w http.ResponseWriter, r *http.Request) {
	id, ok := s.detectionFindingID(w, r)
	if !ok {
		return
	}
	runs, err := s.m.pg.ListFindingDetections(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) listFindingDetectionRules(w http.ResponseWriter, r *http.Request) {
	id, ok := s.detectionFindingID(w, r)
	if !ok {
		return
	}
	rules, err := s.m.pg.ListFindingDetectionRules(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []*db.DetectionRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

// stepView is one line of the run log with the token counts of its call, when the usage ledger has them.
type stepView struct {
	db.DetectionStep
	InputTokens  *int `json:"input_tokens,omitempty"`
	OutputTokens *int `json:"output_tokens,omitempty"`
}

func (s *Server) getFindingDetection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad detection id")
		return
	}
	run, err := pg.GetFindingDetection(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "detection run not found")
		return
	}
	steps, err := pg.ListDetectionSteps(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	usage, err := pg.DetectionStepUsage(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	views := make([]stepView, 0, len(steps))
	for _, st := range steps {
		v := stepView{DetectionStep: st}
		if u, ok := usage[st.CallID]; ok && st.CallID != "" {
			in, out := u.InputTokens, u.OutputTokens
			v.InputTokens, v.OutputTokens = &in, &out
		}
		views = append(views, v)
	}
	writeJSON(w, 200, map[string]any{"run": run, "steps": views})
}

func (s *Server) listDetectionRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad detection id")
		return
	}
	run, err := pg.GetFindingDetection(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "detection run not found")
		return
	}
	rules, err := pg.ListDetectionRules(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []*db.DetectionRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) stopFindingDetection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad detection id")
		return
	}
	run, err := pg.GetFindingDetection(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "detection run not found")
		return
	}
	stopped, err := pg.StopFindingDetection(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if stopped {
		s.det.Stop(id)
		if run.ConversationID != nil {
			// The agent path: end the conversation's turn too, so the model stops at its next step.
			s.chatMu.Lock()
			cancel := s.chatCancel[s.convBusyKey(*run.ConversationID)]
			s.chatMu.Unlock()
			if cancel != nil {
				cancel(agent.AbortChatStoppedByUser)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"stopped": stopped})
}

func (s *Server) deleteFindingDetection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad detection id")
		return
	}
	_, err := pg.DeleteFindingDetection(r.Context(), id)
	switch {
	case errors.Is(err, db.ErrDetectionNotFound):
		writeErr(w, 404, "detection run not found")
	case errors.Is(err, db.ErrDetectionActive):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
