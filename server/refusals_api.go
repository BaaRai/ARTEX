package server

import (
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// refusalStats serves GET /api/refusals/stats?since=<rfc3339|duration>: the
// refusal corpus summarized per category with the terminal split (onda 3.2).
// A full-rate category (bio / frontier_llm / reasoning_extraction) charging
// tokens for nothing is a PROMPT BUG signal — the numbers live one glance
// away so playbooks/intercepts can chase them. Empty since = full history;
// "24h"-style durations are accepted for operator convenience.
func (s *Server) refusalStats(w http.ResponseWriter, r *http.Request) {
	since := time.Time{}
	if q := r.URL.Query().Get("since"); q != "" {
		if parsed, err := time.Parse(time.RFC3339, q); err == nil {
			since = parsed
		} else if d, err := time.ParseDuration(q); err == nil {
			since = time.Now().Add(-d)
		} else {
			writeErr(w, http.StatusBadRequest, "since must be RFC3339 or a duration like 24h")
			return
		}
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	cats, err := pg.RefusalCategoryCounts(r.Context(), since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"categories": cats, "since": since})
}

var _ = db.RefusalCategoryCount{} // keeps the db import honest if the shape moves
