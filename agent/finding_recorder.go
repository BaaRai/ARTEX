package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// TrafficCaptureChecker is implemented by a FindingRecorder that owns the live
// traffic capture (the host's evidence store). Plan() hands it to prove_goal so
// a finding's bound traffic_ref must still exist in that capture. Without it,
// finding proofs are refused (#124, P4.3).
type TrafficCaptureChecker interface {
	TrafficExists(ctx context.Context, trafficID string) (bool, error)
}

// FindingTrafficBinder is the subset of the host evidence store that attaches
// verified traffic to an ALREADY-registered finding (the same path the manual
// bind_finding_traffic tool uses). *evidence.Store satisfies it; report_finding
// type-asserts the injected FindingRecorder to reach it, so test recorders that
// implement only Record keep compiling. This is what lets a re-verification's
// fresh proof land on the existing finding — via verifies_finding_id, or as the
// duplicate-suppression carry-over — instead of minting a duplicate or being
// dropped.
type FindingTrafficBinder interface {
	Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
