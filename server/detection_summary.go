package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
)

// Read endpoints of the detections UI (issue #91), on top of the storage of #88. They are admin-only like the rest
// of the API. The finding summary is attached here and nowhere else: FindingDTO is built from agent-facing data
// only by paths that never call attachDetectionSummaries (issue #87 rule 5; TestDetectionSummaryStaysOutOfAgentFacingOutput).

// attachDetectionSummaries sets DetectionSummary on every DTO that is a standalone finding, with one query. A
// failure is logged and leaves the findings without a summary: the list still answers.
func (s *Server) attachDetectionSummaries(ctx context.Context, items []FindingDTO) {
	ids := make([]int64, 0, len(items))
	for _, d := range items {
		if id, err := strconv.ParseInt(d.FindingID, 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	sums, err := s.m.pg.DetectionSummariesForFindings(ctx, ids)
	if err != nil {
		log.Printf("[detections] summaries: %v", err)
		return
	}
	for i := range items {
		id, err := strconv.ParseInt(items[i].FindingID, 10, 64)
		if err != nil {
			continue
		}
		if sum, ok := sums[id]; ok {
			sum := sum
			items[i].DetectionSummary = &sum
		}
	}
}

// attachDetectionSummary is attachDetectionSummaries for one finding.
func (s *Server) attachDetectionSummary(ctx context.Context, d *FindingDTO) {
	one := []FindingDTO{*d}
	s.attachDetectionSummaries(ctx, one)
	d.DetectionSummary = one[0].DetectionSummary
}

func (s *Server) registerDetectionSummary(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/exploration/findings/detections/active", s.listActiveDetections)
	mux.HandleFunc("GET /api/tasks/{id}/detection-coverage", s.taskDetectionCoverage)
}

// listActiveDetections is the one lightweight poll of the Findings page: every pending or running run.
func (s *Server) listActiveDetections(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingDetections(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detections": items})
}

// taskDetectionCoverage is the header of the task's Detections tab.
func (s *Server) taskDetectionCoverage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	cov, err := pg.TaskDetectionCoverage(r.Context(), tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cov)
}
