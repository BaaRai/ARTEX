package agent

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	coverageFrontierField       = "coverage_frontier"
	plannerFrontierTopUncovered = 10
	plannerFrontierGatePreview  = 5
	workerFrontierTopUncovered  = 25
)

func (t *ToolSet) loadCoverageFrontier(topN int) (*db.CoverageFrontierReport, error) {
	if t.frontierSummaryFn != nil {
		return t.frontierSummaryFn(t.taskID)
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, nil
	}
	_, _, _ = t.as.RefreshFrontierFromTaskAssets(t.taskID)
	return t.as.CoverageFrontierSummary(t.taskID, topN)
}

func (t *ToolSet) loadWorkerCoverageFrontier(topN int) (*db.CoverageFrontierReport, error) {
	if t.frontierSummaryFn != nil {
		return t.frontierSummaryFn(t.taskID)
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, nil
	}
	return t.as.CoverageFrontierSummary(t.taskID, topN)
}

// workerCoverageFrontierBlock returns a concise, bounded, untrusted-data-framed
// block of the task's seeded open frontier cells for a worker prompt in coverage
// mode. In goal mode, when coverage is disabled, or when no open frontier cells
// exist, it returns "" so non-coverage tasks incur zero prompt overhead.
func (t *ToolSet) workerCoverageFrontierBlock(env dataEnvelope) string {
	if t.coverageDisabled {
		return ""
	}
	rep, err := t.loadWorkerCoverageFrontier(workerFrontierTopUncovered)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage || len(rep.TopUncovered) == 0 {
		return ""
	}
	return renderWorkerCoverageFrontier(rep, env)
}

func renderWorkerCoverageFrontier(rep *db.CoverageFrontierReport, env dataEnvelope) string {
	if rep == nil || rep.TaskMode != db.TaskModeCoverage || len(rep.TopUncovered) == 0 {
		return ""
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		parts := []string{
			"surface=" + c.Surface,
			"risk_area=" + c.RiskArea,
		}
		if c.Vector != "" {
			parts = append(parts, "vector="+c.Vector)
		}
		if c.Actor != "" {
			parts = append(parts, "actor="+c.Actor)
		}
		line := "- " + strings.Join(parts, " | ")
		if c.RequiresDevice {
			line += " [device]"
		}
		lines = append(lines, line)
	}
	var b strings.Builder
	if rep.DeviceOpenCount > 0 {
		fmt.Fprintf(&b, "\n\n[Seeded open coverage frontier cells (reference for record_coverage; static open %d, device %d / total %d)]:\n",
			rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount)
	} else {
		fmt.Fprintf(&b, "\n\n[Seeded open coverage frontier cells (reference for record_coverage; open %d / total %d)]:\n",
			rep.OpenCount, rep.TotalCount)
	}
	b.WriteString("Stay on your assigned intent. When calling record_coverage for any cell below, reuse its exact seeded surface, risk_area, vector, and actor verbatim instead of inventing custom variants. A vector http:<method> is one HTTP method of the surface: a test of another method does not cover it. A cell closes only when evidence cites what shows the result: the traffic id of a recorded exchange with that surface and method, or an observed fact tied to recorded tool output (for reported, the finding). Cells marked [device] require runtime device/emulator evidence.\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more open frontier cells", rem)
	}
	return b.String()
}

// coverageFrontierBlock returns the planner's Active-SLAM frontier block when
// the task is in coverage mode. In goal mode it returns "".
func (t *ToolSet) coverageFrontierBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled {
		return ""
	}
	limit := plannerFrontierTopUncovered
	if wrapup {
		limit = plannerWrapupMaxGaps
	}
	rep, err := t.loadCoverageFrontier(limit)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return ""
	}
	return renderCoverageFrontier(rep, wrapup, env)
}

func renderCoverageFrontier(rep *db.CoverageFrontierReport, wrapup bool, env dataEnvelope) string {
	return renderCoverageFrontierForDevice(rep, wrapup, env, sandbox.ADBDeviceConfigured())
}

func renderCoverageFrontierForDevice(rep *db.CoverageFrontierReport, wrapup bool, env dataEnvelope, hasDevice bool) string {
	if rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return ""
	}
	var stateParts []string
	for _, st := range []string{
		db.FrontierStateUntested,
		db.FrontierStateRunning,
		db.FrontierStateVerifiedClean,
		db.FrontierStateVulnerable,
		db.FrontierStateOutOfScope,
		db.FrontierStateWaived,
	} {
		if n := rep.CountsByState[st]; n > 0 {
			stateParts = append(stateParts, fmt.Sprintf("%s %d", st, n))
		}
	}
	stateSummary := "empty"
	if len(stateParts) > 0 {
		stateSummary = strings.Join(stateParts, ", ")
	}
	var b strings.Builder
	if wrapup {
		if rep.DeviceOpenCount > 0 && hasDevice {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): open %d (static %d, device %d) / total %d (%s).]\n", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else if rep.DeviceOpenCount > 0 {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): static open %d (device %d) / total %d (%s).]\n", rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): %d uncovered blind spot(s) remaining out of %d total (%s).]\n", rep.OpenCount, rep.TotalCount, stateSummary)
		}
	} else {
		if rep.DeviceOpenCount > 0 && hasDevice {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): open %d (static %d, device %d) / total %d (%s); task completion requires 0 uncovered cells (ADB device configured) or operator waiver]", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else if rep.DeviceOpenCount > 0 {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): static open %d (device %d) / total %d (%s); static-phase completion requires 0 static open cells or operator waiver]", rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): open %d / total %d (%s); task completion requires 0 uncovered cells or operator waiver]", rep.OpenCount, rep.TotalCount, stateSummary)
		}
		if len(rep.RiskClasses) > 0 {
			fmt.Fprintf(&b, " risk_classes=[%s]", strings.Join(rep.RiskClasses, ", "))
		}
	}
	if rep.DeviceOpenCount > 0 {
		if hasDevice {
			fmt.Fprintf(&b, "\n%d open cell(s) require a device and count toward task completion because an ADB device is configured; if the device is unavailable, have an operator waive them.", rep.DeviceOpenCount)
		} else {
			fmt.Fprintf(&b, "\n%d open cell(s) require a device and do not count toward the static-phase completion stop.", rep.DeviceOpenCount)
		}
	}
	if rep.CandidatesOmitted {
		fmt.Fprintf(&b, "\n(candidate enumeration stopped at the %d-cell cap; scope-declared candidates beyond the cap are not represented)", db.MaxFrontierCellsPerTask)
	}
	b.WriteString(renderCoverageEpoch(rep, hasDevice))
	if len(rep.TopUncovered) == 0 {
		return b.String()
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		line := "- " + c.String()
		if c.Late {
			line += " [late]"
		}
		lines = append(lines, line)
	}
	b.WriteString("\nTop uncovered blind spots (dispatch intents targeting these and record outcomes via record_coverage; a cell closes only on cited recorded proof, and vector=http:<method> is one HTTP method):\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more uncovered cells", rem)
	}
	return b.String()
}

// renderCoverageEpoch says which open cells hold the task open. It is empty when
// all of them do.
func renderCoverageEpoch(rep *db.CoverageFrontierReport, hasDevice bool) string {
	if rep.Epoch == 0 || rep.LateOpenCount == 0 {
		return ""
	}
	text := fmt.Sprintf("\nCoverage epoch %d of at most %d is frozen: %d open cell(s) gate completion. %d open cell(s) marked [late] were found after that", rep.Epoch, rep.MaxEpochs, rep.BlockingOpenCountForDevice(hasDevice), rep.LateOpenCount)
	if rep.Epoch < rep.MaxEpochs {
		return text + ": they gate the next epoch, which starts once this one is covered."
	}
	return text + " and no longer gate completion: test them while the task runs, whatever stays open is reported as untested."
}

// coverageFrontierBlocker returns a non-empty refusal message when the task is
// in coverage mode and still has uncovered frontier cells. In goal mode (or
// when 0 open cells remain), it returns "".
func (t *ToolSet) coverageFrontierBlocker() (string, error) {
	rep, err := t.loadCoverageFrontier(plannerFrontierGatePreview)
	if err != nil {
		return "", err
	}
	if rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return "", nil
	}
	hasDevice := sandbox.ADBDeviceConfigured()
	blocking := rep.BlockingOpenCountForDevice(hasDevice)
	if blocking == 0 {
		if rep.CandidatesOmitted {
			return "coverage mode candidate enumeration was capped; candidates beyond the cap are not represented, so completion cannot be claimed from the open count alone", nil
		}
		return "", nil
	}
	preview := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		if c.Late || c.RequiresDevice && !hasDevice {
			continue
		}
		preview = append(preview, c.String())
	}
	if len(preview) == 0 {
		return fmt.Sprintf("coverage mode requires 0 uncovered frontier cells (%d remaining); cover them via record_coverage or have an operator waive them", blocking), nil
	}
	detail := strings.Join(preview, "; ")
	if rem := blocking - len(preview); rem > 0 {
		detail += fmt.Sprintf(" (+%d more)", rem)
	}
	return fmt.Sprintf("coverage mode requires 0 uncovered frontier cells (%d remaining: %s); cover them via record_coverage or have an operator waive them", blocking, detail), nil
}

// coverageFrontierOpen returns the number of uncovered frontier cells of a
// coverage-mode task, and 0 in goal mode.
func (t *ToolSet) coverageFrontierOpen() (int, error) {
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return 0, err
	}
	return rep.BlockingOpenCountForDevice(sandbox.ADBDeviceConfigured()), nil
}

// coverageFrontierCandidatesOmitted reports whether a coverage-mode
// ingestion stopped enumerating candidates at the cap, so stored rows do not
// cover the whole candidate set.
func (t *ToolSet) coverageFrontierCandidatesOmitted() (bool, error) {
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return false, err
	}
	return rep.CandidatesOmitted, nil
}

// rankOpenIntentsByFrontier reorders the planner's open-intent list using the
// coverage frontier as an ADVISORY signal in goal mode. Previously the frontier
// was read only in coverage mode (coverageFrontierBlock, the worker projection,
// and the completion gate all bail when TaskMode != coverage), so a goal-mode
// task's open intents were ordered purely by stored priority and the frontier's
// systematic blind-spot telemetry never influenced which intent the planner
// dispatched next. This method closes that loop: in goal mode it lets a target
// the frontier marks high-value float ahead of a lower-value one, WITHOUT
// turning goal mode into coverage mode (no gate, no block, order only).
//
// It is a deliberate no-op when coverage is disabled, when no frontier report
// loads, in coverage mode (the frontier already drives dispatch there), and
// when the frontier is empty/flat (rankIntentsByFrontierCells then preserves
// the input order exactly).
func (t *ToolSet) rankOpenIntentsByFrontier(intents []map[string]any) []map[string]any {
	if t.coverageDisabled || len(intents) < 2 {
		return intents
	}
	rep, err := t.loadCoverageFrontier(db.MaxFrontierCellsPerTask)
	if err != nil || rep == nil || rep.TaskMode == db.TaskModeCoverage {
		return intents
	}
	return rankIntentsByFrontierCells(intents, rep.TopUncovered)
}

// frontierSurfaceHost extracts a lowercase hostname from a frontier cell's
// surface, which may be a full URL, a bare host, or a host/path. Returns "" for
// path-only surfaces (e.g. "/admin") that carry no host to match against.
func frontierSurfaceHost(surface string) string {
	s := strings.ToLower(strings.TrimSpace(surface))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(u.Hostname(), ".")
		}
		return ""
	}
	if strings.HasPrefix(s, "/") {
		return ""
	}
	s = strings.TrimPrefix(s, "//")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

// intentMapAssetIDs reads the positive asset ids carried by a compacted intent's
// asset_ids field (JSON numbers decode to float64; legacy string ids are also
// accepted), for exact asset-level matching against frontier cells.
func intentMapAssetIDs(v any) map[int64]struct{} {
	out := map[int64]struct{}{}
	arr, ok := v.([]any)
	if !ok {
		return out
	}
	for _, e := range arr {
		switch x := e.(type) {
		case float64:
			if x > 0 {
				out[int64(x)] = struct{}{}
			}
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && n > 0 {
				out[n] = struct{}{}
			}
		}
	}
	return out
}

// rankIntentsByFrontierCells is the pure core of the goal-mode advisory re-rank.
// It returns a new slice in which intents matching higher-value open frontier
// cells are ordered ahead of those matching lower-value cells. A cell's value is
// its position within the frontier's own TopUncovered ordering (first = highest,
// since BuildFrontierSummary already sorts by workflow stage): worth =
// len(cells)-index. An intent's value is the worth of the best open cell whose
// host appears in the intent's summary or whose asset_id the intent anchors on,
// or 0 when the frontier says nothing about it. The sort is STABLE and keyed on
// these values alone, so an empty or non-matching ("flat") frontier leaves the
// input order exactly unchanged.
func rankIntentsByFrontierCells(intents []map[string]any, cells []db.FrontierCell) []map[string]any {
	if len(intents) < 2 || len(cells) == 0 {
		return intents
	}
	type cellWorth struct {
		host    string
		assetID int64
		worth   int
	}
	n := len(cells)
	worths := make([]cellWorth, 0, n)
	for i, c := range cells {
		worths = append(worths, cellWorth{
			host:    frontierSurfaceHost(c.Surface),
			assetID: c.AssetID,
			worth:   n - i,
		})
	}
	values := make([]int, len(intents))
	for idx, m := range intents {
		summary, _ := m["summary"].(string)
		summary = strings.ToLower(summary)
		assets := intentMapAssetIDs(m["asset_ids"])
		best := 0
		for _, w := range worths {
			match := w.host != "" && summary != "" && strings.Contains(summary, w.host)
			if !match && w.assetID > 0 {
				_, match = assets[w.assetID]
			}
			if match && w.worth > best {
				best = w.worth
			}
		}
		values[idx] = best
	}
	order := make([]int, len(intents))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return values[order[a]] > values[order[b]]
	})
	ranked := make([]map[string]any, len(intents))
	for i, oi := range order {
		ranked[i] = intents[oi]
	}
	return ranked
}
