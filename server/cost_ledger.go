package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// costLedgerAdviceRow is one row of the re-tier advice block: which tier each
// step category maps to for a claude-bound pool. Non-claude pools are always
// volume (no cyber-classifier signal), so the block only states the claude
// split; it is advisory, rebinding lanes to tiers stays an operator action.
type costLedgerAdviceRow struct {
	Category string `json:"category"`
	Tier     string `json:"tier"`
}

// costLedger serves GET /api/tasks/{id}/cost-ledger?since=<rfc3339>: the
// per-task cost ledger grouped by lane x model (db.CostLedger) plus the
// re-tier advice table for each step category. An empty/zero since returns
// full history; a malformed one is a client error.
func (s *Server) costLedger(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		// Direct handler call outside a ServeMux pattern (tests): derive the id
		// from the URL path /api/tasks/{id}/cost-ledger.
		parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
		if len(parts) >= 4 && parts[0] == "api" && parts[1] == "tasks" {
			idStr = parts[2]
		}
	}
	since := time.Time{}
	if q := r.URL.Query().Get("since"); q != "" {
		parsed, err := time.Parse(time.RFC3339, q)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = parsed
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	rows, err := pg.CostLedger(r.Context(), idStr, since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	advice := []costLedgerAdviceRow{}
	for _, cat := range []agent.StepCategory{agent.StepOffensive, agent.StepDefensive, agent.StepRoutine} {
		advice = append(advice, costLedgerAdviceRow{Category: string(cat), Tier: string(agent.TierFor(cat, "claude"))})
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "advice": advice})
}
