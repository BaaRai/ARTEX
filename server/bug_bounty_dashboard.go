package server

import (
	"net/http"
	"strconv"
)

func bugBountyRequestTask(r *http.Request) int64 {
	if raw := r.URL.Query().Get("task"); raw != "" {
		id, _ := strconv.ParseInt(raw, 10, 64)
		return id
	}
	return 0
}

func (s *Server) pgBugBountyDashboard(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	stats, err := s.m.pg.BugBountyDashboardStats(bugBountyRequestTask(r))
	if err != nil {
		writeErr(w, 500, "bug bounty dashboard failed: "+err.Error())
		return
	}
	writeJSON(w, 200, stats)
}

