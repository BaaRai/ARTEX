package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
)

// patchFindingCVSS scores and records a CVSS v3.1 vector on a finding.
// Body: {"vector": "CVSS:3.1/AV:N/...", "confirmed": true}.
//
//	400 — bad id, malformed body, empty vector, or a vector the calculator
//	      rejects (the error message carries the offending metric code);
//	404 — no finding with that id;
//	200 — {"id", "cvss_vector" (canonical, CVSS:3.1-labelled), "cvss_score",
//	      "cvss_confirmed", and "cvss_env_score" when the vector carries a
//	      defined temporal/environmental metric}. Re-sending overwrites
//	      (last write wins).
func (s *Server) patchFindingCVSS(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Vector    string `json:"vector"`
		Confirmed bool   `json:"confirmed"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeErr(w, 400, "bad cvss request body")
		return
	}
	if strings.TrimSpace(body.Vector) == "" {
		writeErr(w, 400, "vector required")
		return
	}
	score, err := s.m.pg.SetFindingCVSS(r.Context(), id, body.Vector, body.Confirmed)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			writeErr(w, 404, "finding not found")
		case strings.HasPrefix(err.Error(), "cvss:"):
			writeErr(w, 400, err.Error()) // validator message includes the metric code
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil { // deleted between the UPDATE and this read
		writeErr(w, 404, "finding not found")
		return
	}
	resp := map[string]any{
		"id":             i64s(id),
		"cvss_vector":    f.CvssVector,
		"cvss_score":     score,
		"cvss_confirmed": f.CvssConfirmed,
	}
	if e := envScoreFor(f.CvssVector); e != nil {
		resp["cvss_env_score"] = *e // absent for a base-only vector: no duplicate number
	}
	writeJSON(w, 200, resp)
}

// envScoreFor derives the environmental score of a stored canonical vector.
// Nil when there is nothing to add: an unscored finding, a vector with no
// defined temporal/environmental metric (its environmental score IS the base
// score), or a hand-edited vector the calculator rejects — a broken row must
// not break the read path.
func envScoreFor(vector string) *float64 {
	if !cvss.HasEnvironmentalMetrics(vector) {
		return nil
	}
	e, err := cvss.AnalyzeEnvironmental(vector)
	if err != nil {
		return nil
	}
	score := e.Score
	return &score
}
