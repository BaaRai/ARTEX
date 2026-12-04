package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/mkilijanek/artex/db"
)

// startDetectionAgent starts a run on the agent path: one run and one conversation, a second start while the run is
// active answers with the same run (202 then 200). The checks run before anything is created.
func (s *Server) startDetectionAgent(w http.ResponseWriter, r *http.Request, findingID int64, notes string) {
	pg := s.m.pg
	a, err := pg.GetAgentByKey(db.FindingDetectionAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "the detection agent does not exist or is not enabled; configure detector under Agent management")
		return
	}
	// A binding under Agent management has no effect on this agent: the tool profile is fixed in code. The start is
	// still refused with the names, so that the configuration is not mistaken for what the agent can do.
	if foreign, err := s.detectorForeignBindings(a); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if len(foreign) > 0 {
		writeErr(w, 409, "the detection agent runs under a fixed tool profile and cannot use bound tools, skills or MCP servers; unbind: "+strings.Join(foreign, ", "))
		return
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	proxy := ""
	if eff := s.effectiveProfileForAgent(a.Key, nil); eff != nil {
		if cfg, ok := s.loadProfileConfig(*eff); ok {
			proxy = cfg.Proxy
		}
	} else if p, _ := pg.ActiveProfile(); p != nil {
		proxy = p.Proxy
	}
	if proxyIsRecording(proxy, s.det.recordingProxy()) {
		writeErr(w, 409, "the LLM profile routes through the traffic recording proxy and cannot be used for detection")
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	run, c, created, err := pg.CreateFindingDetection(r.Context(), db.CreateDetectionInput{FindingID: findingID, Path: "agent", Notes: notes})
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
		busyKey := s.convBusyKey(c.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(c, db.DetectionInitialMessage(findingID, notes), busyKey)
	}
	writeJSON(w, code, run)
}
