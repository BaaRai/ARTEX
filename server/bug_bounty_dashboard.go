package server

import "net/http"

func (s *Server) pgBugBountyDashboard(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	stats, err := s.m.pg.BugBountyDashboardStats(qrtRequestTask(r))
	if err != nil {
		writeErr(w, 500, "bug bounty dashboard failed: "+err.Error())
		return
	}
	writeJSON(w, 200, stats)
}
