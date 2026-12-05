package server

import (
	"context"
	"strconv"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report"
)

// Detections in the task report and the findings exports (issue #93). All of it is for the HTTP handlers of those
// downloads: the data is read only while ARTEX_DETECTION is on, written into a response and nowhere else. No agent
// tool, planner, worker, lesson or checkpoint reads a report or an export (TestReportAndExportsAreNotReadByAgents),
// so nothing here flows back (issue #87 rule 5).

// exportDetections is the detection data of one findings export.
type exportDetections struct {
	byFinding map[int64]*db.DetectionExport
	on        bool
}

// options is what the report functions take; nil with the feature off, so their output is unchanged.
func (d exportDetections) options() []report.Option {
	if !d.on {
		return nil
	}
	return []report.Option{report.WithDetections(d.byFinding)}
}

// exportDetections reads the latest run and rules of every exported finding in two queries. With the switch off it
// reads nothing.
func (s *Server) exportDetections(ctx context.Context, fs []*db.DBFinding) (exportDetections, error) {
	if !s.det.enabled {
		return exportDetections{}, nil
	}
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	m, err := s.m.pg.DetectionExportsForFindings(ctx, ids)
	if err != nil {
		return exportDetections{}, err
	}
	return exportDetections{byFinding: m, on: true}, nil
}

// taskReportDetections is the detection data of the task report: the coverage of the task and the detections of
// the findings the report lists. The report lists graph nodes; each is matched to its finding row by node id
// (db.ExplorationStore.PopulateFindingTrafficIDs, which only reads rows for nodes already visible). nil with the
// switch off.
func (s *Server) taskReportDetections(ctx context.Context, t *Task, nodes []*db.Node) (*report.TaskDetections, error) {
	if !s.det.enabled {
		return nil, nil
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return nil, err
	}
	if err := t.Store.PopulateFindingTrafficIDs(nodes); err != nil {
		return nil, err
	}
	var ids []int64
	for _, n := range nodes {
		if n.FindingID > 0 {
			ids = append(ids, n.FindingID)
		}
	}
	m, err := s.m.pg.DetectionExportsForFindings(ctx, ids)
	if err != nil {
		return nil, err
	}
	cov, err := s.m.pg.TaskDetectionCoverage(ctx, tid)
	if err != nil {
		return nil, err
	}
	return &report.TaskDetections{Coverage: cov, ByFinding: m}, nil
}
