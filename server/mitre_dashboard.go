package server

import "net/http"

func (s *Server) pgMITREDashboard(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	stats, err := s.m.pg.MitreDashboardStats(qrtRequestTask(r))
	if err != nil {
		writeErr(w, 500, "mitre dashboard failed: "+err.Error())
		return
	}
	writeJSON(w, 200, stats)
}
