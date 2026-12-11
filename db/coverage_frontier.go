package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Task execution modes.
const (
	TaskModeGoal     = "goal"     // Existential reachability: stop once goals are proven (default).
	TaskModeCoverage = "coverage" // Active-SLAM coverage: drive uncovered frontier cells to zero.
)

// Frontier cell states.
const (
	FrontierStateUntested      = "untested"
	FrontierStateRunning       = "running"
	FrontierStateVerifiedClean = "verified_clean"
	FrontierStateVulnerable    = "vulnerable"
	FrontierStateWaived        = "waived"
	FrontierStateOutOfScope    = "out_of_scope"
)

// Limits bounding coverage frontier memory and DB growth per task.
const (
	MaxFrontierCellsPerTask = 2000
	MaxCoverageRiskClasses  = 32
	maxCoverageActor        = 128
	maxWaiverReason         = 500
)

var (
	ErrTaskModeInvalid        = errors.New("invalid task_mode: must be goal or coverage")
	ErrCoverageProfileInvalid = errors.New("unknown coverage_profile")
	ErrWaiverReasonRequired   = errors.New("waiver reason is required")
	ErrFrontierInvalidInput   = errors.New("invalid coverage frontier input")
)

var coverageProfiles = map[string][]string{
	"web_api":       {"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"},
	"auth_access":   {"authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors"},
	"recon_surface": {"subdomain_asset", "port_service", "route_discovery", "js_static_secrets", "misconfig"},
}

// CoverageProfileNames returns the sorted list of built-in coverage profile names.
func CoverageProfileNames() []string {
	out := make([]string, 0, len(coverageProfiles))
	for k := range coverageProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CoverageProfileClasses returns a copy of the risk classes for a built-in profile.
func CoverageProfileClasses(profile string) ([]string, bool) {
	cls, ok := coverageProfiles[strings.ToLower(strings.TrimSpace(profile))]
	if !ok {
		return nil, false
	}
	out := make([]string, len(cls))
	copy(out, cls)
	return out, true
}

// NormalizeTaskModeAndCoverage validates task_mode, coverage_profile, and custom
// risk_classes. In coverage mode with neither profile nor classes given, it
// defaults to the curated "web_api" profile so the frontier is never empty.
func NormalizeTaskModeAndCoverage(mode, profile string, classes []string) (string, string, []string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = TaskModeGoal
	}
	if m != TaskModeGoal && m != TaskModeCoverage {
		return "", "", nil, ErrTaskModeInvalid
	}
	p := strings.ToLower(strings.TrimSpace(profile))
	var merged []string
	if p != "" {
		preset, ok := CoverageProfileClasses(p)
		if !ok {
			return "", "", nil, fmt.Errorf("%w: %q (valid: %s)", ErrCoverageProfileInvalid, p, strings.Join(CoverageProfileNames(), ", "))
		}
		merged = append(merged, preset...)
	}
	for _, raw := range classes {
		c := normRiskArea(raw)
		if c == "" {
			continue
		}
		if utf8.RuneCountInString(c) > maxCoverageRiskArea {
			return "", "", nil, fmt.Errorf("coverage risk class %q exceeds max length %d", c, maxCoverageRiskArea)
		}
		merged = append(merged, c)
	}
	if m == TaskModeCoverage && len(merged) == 0 {
		p = "web_api"
		merged, _ = CoverageProfileClasses(p)
	}
	// Deduplicate while preserving order, up to MaxCoverageRiskClasses.
	seen := make(map[string]bool, len(merged))
	out := make([]string, 0, len(merged))
	for _, c := range merged {
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == MaxCoverageRiskClasses {
			break
		}
	}
	return m, p, out, nil
}

// FrontierKey uniquely identifies a cell inside a task's coverage frontier.
type FrontierKey struct {
	Surface  string `json:"surface"`
	RiskArea string `json:"risk_area"`
	Actor    string `json:"actor,omitempty"`
}

// FrontierCell is one row in coverage_frontier.
type FrontierCell struct {
	Surface      string    `json:"surface"`
	RiskArea     string    `json:"risk_area"`
	Actor        string    `json:"actor,omitempty"`
	State        string    `json:"state"`
	AssetID      int64     `json:"asset_id,omitempty"`
	IntentID     int64     `json:"intent_id,omitempty"`
	Evidence     string    `json:"evidence,omitempty"`
	WaiverReason string    `json:"waiver_reason,omitempty"`
	WaivedBy     string    `json:"waived_by,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// String formats a compact one-line representation of the cell.
func (c FrontierCell) String() string {
	base := c.RiskArea + " @ " + c.Surface
	if c.Actor != "" {
		base += " [actor=" + c.Actor + "]"
	}
	return base
}

// CoverageFrontierReport summarizes a task's Active-SLAM frontier.
type CoverageFrontierReport struct {
	TaskMode      string         `json:"task_mode"`
	Profile       string         `json:"coverage_profile,omitempty"`
	RiskClasses   []string       `json:"coverage_risk_classes"`
	CountsByState map[string]int `json:"counts_by_state"`
	OpenCount     int            `json:"open_count"`
	TotalCount    int            `json:"total_count"`
	Capped        bool           `json:"capped,omitempty"`
	TopUncovered  []FrontierCell `json:"top_uncovered"`
}

// FrontierStateForOutcome maps a record_coverage outcome (with evidence/reason)
// to its corresponding coverage_frontier state.
func FrontierStateForOutcome(e CoverageEntry) string {
	switch strings.ToLower(strings.TrimSpace(e.Outcome)) {
	case OutcomeReported:
		return FrontierStateVulnerable
	case OutcomeNoIssueFound:
		if strings.TrimSpace(e.Evidence) != "" {
			return FrontierStateVerifiedClean
		}
		return FrontierStateUntested
	case OutcomeRuledOut, OutcomeNotApplicable:
		if strings.TrimSpace(e.Reason) != "" {
			return FrontierStateOutOfScope
		}
		return FrontierStateUntested
	case OutcomeNeedsFollowUp:
		return FrontierStateUntested
	default:
		return FrontierStateUntested
	}
}

// BuildFrontierSummary computes a deterministic CoverageFrontierReport from a
// list of frontier cells (pure function for unit tests and DB aggregation).
func BuildFrontierSummary(mode, profile string, riskClasses []string, cells []FrontierCell, topN int) *CoverageFrontierReport {
	if mode == "" {
		mode = TaskModeGoal
	}
	if riskClasses == nil {
		riskClasses = []string{}
	}
	counts := map[string]int{}
	open := make([]FrontierCell, 0)
	for _, c := range cells {
		counts[c.State]++
		if c.State == FrontierStateUntested || c.State == FrontierStateRunning {
			open = append(open, c)
		}
	}
	sort.Slice(open, func(i, j int) bool {
		// Prioritize untested before running, then deterministic risk_area -> surface -> actor.
		if open[i].State != open[j].State {
			return open[i].State == FrontierStateUntested
		}
		if open[i].RiskArea != open[j].RiskArea {
			return open[i].RiskArea < open[j].RiskArea
		}
		if open[i].Surface != open[j].Surface {
			return open[i].Surface < open[j].Surface
		}
		return open[i].Actor < open[j].Actor
	})
	if topN <= 0 {
		topN = 10
	}
	top := open
	if len(top) > topN {
		top = top[:topN]
	}
	return &CoverageFrontierReport{
		TaskMode:      mode,
		Profile:       profile,
		RiskClasses:   riskClasses,
		CountsByState: counts,
		OpenCount:     len(open),
		TotalCount:    len(cells),
		Capped:        len(cells) >= MaxFrontierCellsPerTask,
		TopUncovered:  top,
	}
}

func normCoverageActor(actor string) (string, error) {
	a := NormalizeCoverageField(actor)
	if utf8.RuneCountInString(a) > maxCoverageActor {
		return "", fmt.Errorf("actor too long (max %d)", maxCoverageActor)
	}
	return a, nil
}

// TaskCoverageConfig returns a task's task_mode, coverage_profile, and risk_classes.
// Missing rows default safely to goal mode.
func (s *AssetStore) TaskCoverageConfig(taskID int64) (mode, profile string, classes []string, err error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return TaskModeGoal, "", nil, nil
	}
	var rawClasses []byte
	err = s.db.QueryRow(`SELECT COALESCE(task_mode,'goal'), COALESCE(coverage_profile,''), COALESCE(coverage_risk_classes,'[]'::jsonb)
FROM tasks WHERE id=$1`, taskID).Scan(&mode, &profile, &rawClasses)
	if err == sql.ErrNoRows {
		return TaskModeGoal, "", nil, nil
	}
	if err != nil {
		return TaskModeGoal, "", nil, err
	}
	if len(rawClasses) > 0 {
		_ = json.Unmarshal(rawClasses, &classes)
	}
	if mode == "" {
		mode = TaskModeGoal
	}
	return mode, profile, classes, nil
}

type frontierSurface struct {
	Surface string
	AssetID int64
}

// SeedCoverageFrontier inserts untested frontier cells for surfaces x riskAreas
// up to MaxFrontierCellsPerTask. Existing cells are preserved untouched.
func (s *AssetStore) SeedCoverageFrontier(taskID int64, surfaces []frontierSurface, riskAreas []string, actor string) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(surfaces) == 0 || len(riskAreas) == 0 {
		return 0, false, nil
	}
	normActor, err := normCoverageActor(actor)
	if err != nil {
		return 0, false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, false, err
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return 0, false, err
	}
	if current >= MaxFrontierCellsPerTask {
		return 0, true, tx.Commit()
	}
	added := 0
	capped := false
	for _, sf := range surfaces {
		surf := NormalizeCoverageField(sf.Surface)
		if surf == "" || utf8.RuneCountInString(surf) > maxCoverageSurface {
			continue
		}
		for _, ra := range riskAreas {
			risk := normRiskArea(ra)
			if risk == "" || utf8.RuneCountInString(risk) > maxCoverageRiskArea {
				continue
			}
			if current+added >= MaxFrontierCellsPerTask {
				capped = true
				break
			}
			res, err := tx.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, state, asset_id)
VALUES ($1,$2,$3,$4,'untested',$5)
ON CONFLICT (task_id, surface, risk_area, actor) DO NOTHING`,
				taskID, surf, risk, normActor, nullID(sf.AssetID))
			if err != nil {
				return 0, false, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				added++
			}
		}
		if capped {
			break
		}
	}
	return added, capped, tx.Commit()
}

// RefreshFrontierFromTaskAssets materializes frontier cells for a coverage-mode
// task from its declared in-scope assets x effective risk classes (configured
// classes union goal vulnclass). No-op in goal mode.
func (s *AssetStore) RefreshFrontierFromTaskAssets(taskID int64) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, false, nil
	}
	mode, _, configured, err := s.TaskCoverageConfig(taskID)
	if err != nil || mode != TaskModeCoverage {
		return 0, false, err
	}
	var goalClasses []string
	_ = s.scanStrings(&goalClasses, `SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1`, taskID)
	_, _, riskAreas, err := NormalizeTaskModeAndCoverage(TaskModeCoverage, "", append(append([]string(nil), configured...), goalClasses...))
	if err != nil || len(riskAreas) == 0 {
		return 0, false, err
	}
	var expID int64
	if err := s.db.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT id, label FROM target WHERE label <> '' ORDER BY id`, taskID, expID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	var surfaces []frontierSurface
	for rows.Next() {
		var sf frontierSurface
		if err := rows.Scan(&sf.AssetID, &sf.Surface); err != nil {
			return 0, false, err
		}
		surfaces = append(surfaces, sf)
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return s.SeedCoverageFrontier(taskID, surfaces, riskAreas, "")
}

// SeedFrontierSurfaces seeds explicit surfaces (for example newly discovered
// assets from a worker run) when the task is in coverage mode.
func (s *AssetStore) SeedFrontierSurfaces(taskID int64, assets []*Asset) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(assets) == 0 {
		return 0, false, nil
	}
	mode, _, configured, err := s.TaskCoverageConfig(taskID)
	if err != nil || mode != TaskModeCoverage || len(configured) == 0 {
		return 0, false, err
	}
	surfaces := make([]frontierSurface, 0, len(assets))
	for _, a := range assets {
		if a == nil {
			continue
		}
		label := strings.TrimSpace(a.URL)
		if label == "" {
			label = strings.TrimSpace(a.Domain)
		}
		if label == "" {
			label = strings.TrimSpace(a.IP)
		}
		if label == "" {
			continue
		}
		surfaces = append(surfaces, frontierSurface{Surface: label, AssetID: a.ID})
	}
	return s.SeedCoverageFrontier(taskID, surfaces, configured, "")
}

// syncFrontierFromEntryTx updates (or inserts in coverage mode) the matching
// coverage_frontier cell inside RecordCoverage's transaction. Waived cells stay
// waived unless a vulnerability is reported.
func syncFrontierFromEntryTx(tx *sql.Tx, taskID int64, e CoverageEntry) error {
	var mode string
	if err := tx.QueryRow(`SELECT COALESCE(task_mode,'goal') FROM tasks WHERE id=$1`, taskID).Scan(&mode); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	nextState := FrontierStateForOutcome(e)
	res, err := tx.Exec(`UPDATE coverage_frontier
SET state = CASE
      WHEN state = 'waived' AND $5 <> 'vulnerable' THEN state
      ELSE $5
    END,
    intent_id = COALESCE($6, intent_id),
    evidence = CASE WHEN $7 <> '' THEN $7 ELSE evidence END,
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4`,
		taskID, e.Surface, e.RiskArea, e.Actor, nextState, nullID(e.IntentID), e.Evidence)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	// If actor-specific entry had no actor-specific cell, also advance an actor-agnostic cell if present.
	if e.Actor != "" {
		res2, err := tx.Exec(`UPDATE coverage_frontier
SET state = CASE
      WHEN state = 'waived' AND $4 <> 'vulnerable' THEN state
      ELSE $4
    END,
    intent_id = COALESCE($5, intent_id),
    evidence = CASE WHEN $6 <> '' THEN $6 ELSE evidence END,
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=''`,
			taskID, e.Surface, e.RiskArea, nextState, nullID(e.IntentID), e.Evidence)
		if err != nil {
			return err
		}
		if n2, _ := res2.RowsAffected(); n2 > 0 {
			return nil
		}
	}
	if mode != TaskModeCoverage {
		return nil
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return err
	}
	if current >= MaxFrontierCellsPerTask {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, state, intent_id, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id, surface, risk_area, actor) DO NOTHING`,
		taskID, e.Surface, e.RiskArea, e.Actor, nextState, nullID(e.IntentID), e.Evidence)
	return err
}

// WaiveFrontierCells marks one or more open frontier cells as waived by an
// operator. A non-empty reason is required.
func (s *AssetStore) WaiveFrontierCells(taskID int64, keys []FrontierKey, reason, waivedBy string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, fmt.Errorf("valid task_id is required")
	}
	reason = NormalizeCoverageField(reason)
	if reason == "" {
		return 0, ErrWaiverReasonRequired
	}
	if utf8.RuneCountInString(reason) > maxWaiverReason {
		return 0, fmt.Errorf("%w: waiver reason too long (max %d)", ErrFrontierInvalidInput, maxWaiverReason)
	}
	if len(keys) == 0 {
		return 0, fmt.Errorf("%w: at least one frontier cell is required", ErrFrontierInvalidInput)
	}
	waivedBy = NormalizeCoverageField(waivedBy)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, err
	}
	updated := 0
	for _, k := range keys {
		surf := NormalizeCoverageField(k.Surface)
		risk := normRiskArea(k.RiskArea)
		actor, err := normCoverageActor(k.Actor)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrFrontierInvalidInput, err)
		}
		if surf == "" || risk == "" {
			return 0, fmt.Errorf("%w: surface and risk_area are required for each cell", ErrFrontierInvalidInput)
		}
		res, err := tx.Exec(`UPDATE coverage_frontier
SET state='waived', waiver_reason=$5, waived_by=$6, updated_at=now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND state IN ('untested','running')`,
			taskID, surf, risk, actor, reason, waivedBy)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += int(n)
		}
	}
	return updated, tx.Commit()
}

// CoverageFrontierSummary returns the task's Active-SLAM frontier report.
func (s *AssetStore) CoverageFrontierSummary(taskID int64, topN int) (*CoverageFrontierReport, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return BuildFrontierSummary(TaskModeGoal, "", nil, nil, topN), nil
	}
	mode, profile, classes, err := s.TaskCoverageConfig(taskID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT surface, risk_area, COALESCE(actor,''), state, COALESCE(asset_id,0), COALESCE(intent_id,0),
COALESCE(evidence,''), COALESCE(waiver_reason,''), COALESCE(waived_by,''), updated_at
FROM coverage_frontier WHERE task_id=$1 ORDER BY risk_area, surface, actor`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cells []FrontierCell
	for rows.Next() {
		var c FrontierCell
		if err := rows.Scan(&c.Surface, &c.RiskArea, &c.Actor, &c.State, &c.AssetID, &c.IntentID, &c.Evidence, &c.WaiverReason, &c.WaivedBy, &c.UpdatedAt); err != nil {
			return nil, err
		}
		cells = append(cells, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return BuildFrontierSummary(mode, profile, classes, cells, topN), nil
}
