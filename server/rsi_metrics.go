package server

import (
	"log"
	"net/http"

	"github.com/Autumn-27/artex/rsi/lift"
)

// rsiMetrics is a read-only report of the RSI subsystem: the lesson library by
// kind and status, live vs withdrawn evidence, task counts per usage mode, the
// retest verdict distribution, and the counterfactual lift of lesson injection
// (inject arm confirm-rate minus holdout arm confirm-rate, in parts per
// thousand). It never extracts, injects, or writes.
func (s *Server) rsiMetrics(w http.ResponseWriter, r *http.Request) {
	m, err := s.m.PG().RSIMetricsSnapshot(r.Context())
	if err != nil {
		log.Printf("[rsi] metrics snapshot failed: %v", err)
		writeErr(w, 500, "rsi metrics query failed")
		return
	}
	corpusRows, err := s.m.PG().RSILiftCorpus(r.Context())
	if err != nil {
		log.Printf("[rsi] lift corpus failed: %v", err)
		writeErr(w, 500, "rsi lift query failed")
		return
	}
	corpus := make([]lift.ArmFinding, len(corpusRows))
	for i, row := range corpusRows {
		corpus[i] = lift.ArmFinding{Arm: row.Arm, Status: row.Status}
	}
	l := lift.Measure(corpus)
	drift, err := s.m.PG().RSIGroundingSnapshot(r.Context())
	if err != nil {
		log.Printf("[rsi] grounding snapshot failed: %v", err)
		writeErr(w, 500, "rsi grounding query failed")
		return
	}
	writeJSON(w, 200, map[string]any{
		"metrics": m,
		"lift": map[string]any{
			"inject_per_mille":  l.Inject.PerMille(),
			"holdout_per_mille": l.Holdout.PerMille(),
			"delta_per_mille":   l.DeltaPerMille(),
			"inject_n":          l.InjectN,
			"holdout_n":         l.HoldoutN,
		},
		"holdout_per_mille_configured": rsiHoldoutPerMille(),
		"grounding":                    drift,
	})
}
