package agent

import (
	"context"
	"log/slog"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// DupBetter is the duplicate_status of a report that was refused as a duplicate
// (agent/triage.go, agent/finding_fingerprint.go) but proves the defect better
// than the finding it repeats. That it repeats the finding may be a model's
// answer; that it is better is only ever the recorder's, from bound traffic.
const DupBetter = "DUP_BETTER"

// improveDuplicate hands the traffic and the evidence of a duplicate report to a
// recorder that can compare them with the finding, and says in res when the
// finding got a better proof. It changes nothing without such a recorder, on a
// doubt about the report, or on an error: bindDuplicateTraffic, which runs next,
// binds the traffic either way and finds it bound already after this.
func (t *ToolSet) improveDuplicate(ctx context.Context, res map[string]any, findingID int64, evidence string, refs []db.TrafficRef, doubt string) {
	improver, ok := t.findingRecorder.(DuplicateProofImprover)
	if !ok || len(refs) == 0 || doubt != "" {
		return
	}
	better, err := improver.BindBetterForTask(ctx, t.taskID, findingID, refs, evidence)
	if err != nil {
		slog.Info("[triage] duplicate not compared with the existing finding", "finding_id", findingID, "err", err)
		return
	}
	if len(better) == 0 {
		return
	}
	slog.Info("[triage] duplicate improved the existing finding", "finding_id", findingID, "better", strings.Join(better, ","))
	res["duplicate_status"] = DupBetter
	res["better"] = better
	res["better_note"] = "This report proves the existing finding better than what it held, so its evidence was added to that finding, after the earlier evidence. The finding keeps its status. A report written before this no longer matches the evidence."
}
