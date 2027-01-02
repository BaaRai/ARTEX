package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Reassessment requests a bounded re-check of the task's target: newly
// recognized subdomains/endpoints and the most important endpoints already in
// scope. A request is persisted as a task setting so the operator UI can show
// what was selected; in coverage mode it also reopens matching completed
// frontier cells, while goal mode leaves execution to the planner through the
// hint the server attaches.
const (
	DefaultReassessmentLimit = 20
	MaxReassessmentLimit     = 50
	MaxReassessmentReason    = 120

	reassessmentPlanPrefix = "reassessment.plan."
	maxReassessmentScan    = 2000

	// ReassessmentTargetAsset is a target for the planner to test again.
	ReassessmentTargetAsset = "target_asset"
	// ReassessmentReopenCell is a completed coverage cell reopened for a fresh
	// result through the normal record_coverage flow.
	ReassessmentReopenCell = "reopen_cell"
	// ReassessmentHintOrigin identifies the planner hint/trigger written by a
	// reassessment request. It is deliberately not "human": the hint carries
	// target-derived text, so planner renderers must frame it as untrusted data.
	ReassessmentHintOrigin = "reassessment"
)

var (
	ErrReassessmentInvalid = errors.New("invalid reassessment request")
)

// ReassessmentItem is one selected target of a reassessment plan.
type ReassessmentItem struct {
	AssetID       int64  `json:"asset_id,omitempty"`
	Type          string `json:"type,omitempty"`
	Surface       string `json:"surface"`
	URL           string `json:"url,omitempty"`
	Domain        string `json:"domain,omitempty"`
	RiskArea      string `json:"risk_area,omitempty"`
	Actor         string `json:"actor,omitempty"`
	Vector        string `json:"vector,omitempty"`
	Action        string `json:"action"`
	New           bool   `json:"new,omitempty"`
	PreviousState string `json:"previous_state,omitempty"`
	Reason        string `json:"reason"`
	Priority      int    `json:"priority"`
}

// ReassessmentPlan is the bounded snapshot produced by RequestReassessment.
type ReassessmentPlan struct {
	TaskID             int64              `json:"task_id"`
	RequestedAt        time.Time          `json:"requested_at,omitzero"`
	BaselineAt         time.Time          `json:"baseline_at,omitempty"`
	Mode               string             `json:"mode,omitempty"`
	Reason             string             `json:"reason,omitempty"`
	NewAssets          int                `json:"new_assets"`
	ImportantEndpoints int                `json:"important_endpoints"`
	Reopened           int                `json:"reopened"`
	Candidates         int                `json:"candidates"`
	Omitted            int                `json:"omitted"`
	HintID             int64              `json:"hint_id,omitempty"`
	GoalID             int64              `json:"goal_id,omitempty"`
	OmittedNewAssetIDs []int64            `json:"omitted_new_asset_ids,omitempty"`
	Items              []ReassessmentItem `json:"items"`
}

func reassessmentPlanKey(taskID int64) string {
	return reassessmentPlanPrefix + strconv.FormatInt(taskID, 10)
}

// deleteTaskReassessmentPlan removes the persisted plan (and its operator
// reason) inside the task deletion transaction. The plan lives in the global
// settings table, so it does not disappear through the task/exploration
// cascade on its own.
func deleteTaskReassessmentPlan(q interface {
	Exec(query string, args ...any) (sql.Result, error)
}, taskID int64) error {
	_, err := q.Exec(`DELETE FROM settings WHERE key=$1`, reassessmentPlanKey(taskID))
	return err
}

// LatestReassessmentPlan returns the last stored plan for a task, or an empty
// plan when none has been requested yet.
func (s *AssetStore) LatestReassessmentPlan(taskID int64) (*ReassessmentPlan, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return &ReassessmentPlan{Items: []ReassessmentItem{}}, nil
	}
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=$1`, reassessmentPlanKey(taskID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return &ReassessmentPlan{TaskID: taskID, Items: []ReassessmentItem{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var plan ReassessmentPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return nil, fmt.Errorf("decode reassessment plan for task %d: %w", taskID, err)
	}
	if plan.Items == nil {
		plan.Items = []ReassessmentItem{}
	}
	if plan.RequestedAt.IsZero() {
		plan.RequestedAt = time.Time{}
	}
	return &plan, nil
}

// DeliverReassessmentHint atomically creates the planner hint for the latest
// saved plan, anchors it to the selected assets, creates an open goal when
// requested for a goal-mode task, and records the handoff ids on the plan.
// The returned booleans report inserts performed by this call, so callers
// notify and revive only when this transaction actually created work. Repeating
// the call after a successful delivery is a no-op, while a failed delivery
// leaves the plan pending so a retry can complete the handoff without
// rebuilding the candidate selection.
func (s *AssetStore) DeliverReassessmentHint(taskID int64, text string, anchors []int64, goalText string, expectedRequestedAt time.Time) (*ReassessmentPlan, bool, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, false, false, ErrReassessmentInvalid
	}
	text = strings.TrimSpace(text)
	goalText = strings.TrimSpace(goalText)
	if utf8.RuneCountInString(text) > 20000 || utf8.RuneCountInString(goalText) > 500 {
		return nil, false, false, fmt.Errorf("%w: reassessment handoff text is too long", ErrReassessmentInvalid)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var expID int64
	if err := tx.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&expID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, false, fmt.Errorf("%w: task not found", ErrReassessmentInvalid)
		}
		return nil, false, false, err
	}
	if expID <= 0 {
		return nil, false, false, fmt.Errorf("%w: task has no exploration", ErrReassessmentInvalid)
	}
	var raw string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1 FOR UPDATE`, reassessmentPlanKey(taskID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, false, fmt.Errorf("%w: no saved reassessment plan", ErrReassessmentInvalid)
	}
	if err != nil {
		return nil, false, false, err
	}
	var plan ReassessmentPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return nil, false, false, fmt.Errorf("%w: invalid saved reassessment plan", ErrReassessmentInvalid)
	}
	if plan.RequestedAt.IsZero() {
		return nil, false, false, fmt.Errorf("%w: no saved reassessment plan", ErrReassessmentInvalid)
	}
	if !expectedRequestedAt.IsZero() && !plan.RequestedAt.Equal(expectedRequestedAt) {
		return nil, false, false, fmt.Errorf("%w: reassessment plan changed before handoff", ErrReassessmentInvalid)
	}
	if plan.Items == nil {
		plan.Items = []ReassessmentItem{}
	}
	if err := validateReassessmentPlanScope(tx, taskID, expID, plan.Items); err != nil {
		return nil, false, false, err
	}
	if len(plan.Items) == 0 {
		return &plan, false, false, tx.Commit()
	}
	hintCreated, goalCreated := false, false
	if plan.HintID == 0 {
		clean := make([]int64, 0, len(anchors))
		seen := map[int64]bool{}
		for _, a := range anchors {
			if a > 0 && !seen[a] {
				seen[a] = true
				clean = append(clean, a)
			}
		}
		if len(clean) > 0 {
			if err := checkAnchorAssetsContext(context.Background(), tx, clean); err != nil {
				return nil, false, false, err
			}
		}
		payload, err := json.Marshal(map[string]any{"text": text})
		if err != nil {
			return nil, false, false, err
		}
		var hintID int64
		if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, 0, 'active', $4) RETURNING id`, expID, KindHint, string(payload), ReassessmentHintOrigin).Scan(&hintID); err != nil {
			return nil, false, false, err
		}
		for _, assetID := range clean {
			if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, hintID, assetID); err != nil {
				return nil, false, false, err
			}
		}
		plan.HintID = hintID
		hintCreated = true
	}
	if plan.GoalID == 0 && goalText != "" {
		var openGoals int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND state='open'`, expID, KindGoal).Scan(&openGoals); err != nil {
			return nil, false, false, err
		}
		if openGoals == 0 {
			goalPayload, err := json.Marshal(map[string]any{"text": goalText})
			if err != nil {
				return nil, false, false, err
			}
			var goalID int64
			if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, 0, 'open', 'human') RETURNING id`, expID, KindGoal, string(goalPayload)).Scan(&goalID); err != nil {
				return nil, false, false, err
			}
			var originID int64
			if err := tx.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND state='origin' ORDER BY id LIMIT 1`,
				expID, KindFact).Scan(&originID); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, false, false, err
			}
			if originID > 0 {
				if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, expID, originID, RelSpawns, goalID); err != nil {
					return nil, false, false, err
				}
			}
			plan.GoalID = goalID
			goalCreated = true
		}
	}
	updated, err := json.Marshal(plan)
	if err != nil {
		return nil, false, false, err
	}
	if _, err := tx.Exec(insertSettings+"($1,$2)"+updateSettings, reassessmentPlanKey(taskID), string(updated)); err != nil {
		return nil, false, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, false, err
	}
	return &plan, hintCreated, goalCreated, nil
}

type reassessmentCandidate struct {
	item       ReassessmentItem
	score      int
	cellID     int64
	assetLabel string
	assetType  string
	isNew      bool
}

type reassessmentAssetRow struct {
	ID      int64
	Type    string
	Label   string
	URL     string
	Domain  string
	Created time.Time
	IsNew   bool
}

type reassessmentCellRow struct {
	ID        int64
	Surface   string
	RiskArea  string
	Actor     string
	Vector    string
	State     string
	AssetID   int64
	AssetType string
	AssetURL  string
	Domain    string
	IsNew     bool
}

type reassessmentCategory struct {
	reason string
	score  int
	words  map[string]bool
}

var reassessmentCategories = []reassessmentCategory{
	{"important_auth", 45, wordSet("auth", "login", "signin", "signup", "register", "token", "tokens", "oauth", "oauth2", "session", "sessions", "refresh", "sso", "otp", "verify", "verification", "reset")},
	{"important_admin", 40, wordSet("admin", "administrator", "internal", "manage", "management", "private", "debug", "console")},
	{"important_payment", 40, wordSet("payment", "payments", "pay", "checkout", "invoice", "invoices", "order", "orders", "wallet", "transaction", "transactions", "refund")},
	{"important_upload", 35, wordSet("upload", "uploads", "import", "export", "attachment", "attachments", "file", "files")},
	{"important_config", 30, wordSet("config", "configuration", "settings", "setup", "install", "env", "backup", "migration")},
	{"important_account", 30, wordSet("account", "accounts", "user", "users", "profile", "me", "member", "members")},
	{"important_api", 30, wordSet("api", "graphql", "grpc", "rest", "v1", "v2", "v3", "swagger", "openapi")},
	{"important_docs", 25, wordSet("docs", "doc", "documentation", "help", "spec")},
}

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// reassessmentSurfaceCategory returns the highest-priority path category for a
// surface. It is deterministic and bounded so the plan is testable without a
// model call.
func reassessmentSurfaceCategory(surface string) (string, int) {
	low := strings.ToLower(strings.TrimSpace(surface))
	if low == "" {
		return "", 0
	}
	path := low
	if strings.Contains(low, "://") {
		if u, err := url.Parse(low); err == nil {
			path = strings.ToLower(u.Path)
		}
	}
	words := strings.FieldsFunc(path, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
	})
	if len(words) == 0 {
		words = strings.FieldsFunc(low, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
		})
	}
	bestReason, bestScore := "", 0
	for _, cat := range reassessmentCategories {
		for _, w := range words {
			if cat.words[w] || cat.words[strings.Trim(w, "-_")] {
				if cat.score > bestScore {
					bestReason, bestScore = cat.reason, cat.score
				}
				break
			}
		}
	}
	if strings.Contains(low, "?") && bestScore > 0 {
		bestScore += 5
	}
	return bestReason, bestScore
}

func reassessmentAssetScore(assetType, surface string, isNew, followUp bool) (int, []string) {
	score := 10
	switch strings.ToLower(strings.TrimSpace(assetType)) {
	case "subdomain":
		score = 20
	case "service":
		score = 20
	case "endpoint":
		score = 15
	case "app":
		score = 15
	}
	var reasons []string
	if isNew {
		score += 30
		kind := strings.ToLower(strings.TrimSpace(assetType))
		if kind == "" {
			kind = "asset"
		}
		reasons = append(reasons, "new_"+kind)
	}
	if _, pathScore := reassessmentSurfaceCategory(surface); pathScore > 0 {
		reason, _ := reassessmentSurfaceCategory(surface)
		score += pathScore
		reasons = append(reasons, reason)
	}
	if followUp {
		score += 25
		reasons = append(reasons, "needs_follow_up")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "important_endpoint")
	}
	return score, reasons
}

func joinReassessmentReasons(reasons []string) string {
	seen := map[string]bool{}
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return strings.Join(out, "+")
}

func assetTypeForSurface(surface, assetType string) string {
	if strings.TrimSpace(assetType) != "" {
		return assetType
	}
	if strings.Contains(surface, "://") {
		return "endpoint"
	}
	return "subdomain"
}

type reassessmentScopeMatcher struct {
	hasScopeRows   bool
	domains        []string
	exactHosts     []string
	nets           []*net.IPNet
	companyDomains []string
	apps           []string
}

func hostFromReassessmentSurface(surface string) string {
	s := strings.TrimSpace(surface)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	host := s
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func domainMatchesScope(host, scope string) bool {
	scope = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(scope)), ".")
	return scope != "" && (host == scope || strings.HasSuffix(host, "."+scope))
}

func (m *reassessmentScopeMatcher) allowsSurface(surface string) bool {
	if m == nil || !m.hasScopeRows {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(surface))
	if low == "" {
		return false
	}
	for _, pkg := range m.apps {
		base := "android:" + pkg
		if low == base || strings.HasPrefix(low, base+"/") {
			return true
		}
	}
	host := hostFromReassessmentSurface(surface)
	if host == "" {
		return false
	}
	for _, d := range m.exactHosts {
		if host == strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".") {
			return true
		}
	}
	for _, d := range m.domains {
		if domainMatchesScope(host, d) {
			return true
		}
	}
	for _, d := range m.companyDomains {
		if domainMatchesScope(host, d) {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range m.nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func loadReassessmentScopeMatcher(tx *sql.Tx, taskID, expID int64) (*reassessmentScopeMatcher, error) {
	m := &reassessmentScopeMatcher{}
	rows, err := tx.Query(`WITH `+covTargetCTE+`
SELECT ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.company_id,0), COALESCE(ts.value,'')
FROM scope_rows ts WHERE ts.approved_by_operator = true`, taskID, expID)
	if err != nil {
		return nil, err
	}
	var companyIDs []int64
	for rows.Next() {
		var kind, domain, netText, value string
		var companyID int64
		if err := rows.Scan(&kind, &domain, &netText, &companyID, &value); err != nil {
			rows.Close()
			return nil, err
		}
		m.hasScopeRows = true
		switch kind {
		case "root_domain":
			if d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."); d != "" {
				m.domains = append(m.domains, d)
			}
		case "subdomain", "exact_host":
			if d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."); d != "" {
				m.exactHosts = append(m.exactHosts, d)
			}
		case "ip", "cidr":
			if _, n, err := net.ParseCIDR(strings.TrimSpace(netText)); err == nil {
				m.nets = append(m.nets, n)
			} else if ip := net.ParseIP(strings.TrimSpace(netText)); ip != nil {
				bits := 128
				if ip.To4() != nil {
					bits = 32
				}
				m.nets = append(m.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
		case "app":
			if p, err := NormalizeAndroidPackage(value); err == nil {
				m.apps = append(m.apps, p)
			}
		case "company":
			if companyID > 0 {
				companyIDs = append(companyIDs, companyID)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(companyIDs) > 0 {
		crows, err := tx.Query(`SELECT domain FROM company_scope
WHERE company_id = ANY($1::bigint[]) AND kind = 'domain' AND domain IS NOT NULL AND approved_by_operator = true`, companyIDs)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var domain string
			if err := crows.Scan(&domain); err != nil {
				crows.Close()
				return nil, err
			}
			if d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."); d != "" {
				m.companyDomains = append(m.companyDomains, d)
			}
		}
		if err := crows.Err(); err != nil {
			crows.Close()
			return nil, err
		}
		crows.Close()
	}
	return m, nil
}

// validateReassessmentPlanScope rechecks a saved plan while its task is locked.
// Asset IDs are authoritative for ICP and other attribute-only scope kinds. An
// asset-less item has no such evidence for ICP/keyword/company rules, so only
// the scope kinds that can be proved from its normalized surface are allowed.
func validateReassessmentPlanScope(tx *sql.Tx, taskID, expID int64, items []ReassessmentItem) error {
	assetIDs := make([]int64, 0, len(items))
	matcher, err := loadReassessmentScopeMatcher(tx, taskID, expID)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.AssetID > 0 {
			assetIDs = append(assetIDs, item.AssetID)
			continue
		}
		if !matcher.allowsSurface(item.Surface) {
			return fmt.Errorf("%w: saved reassessment target %q is no longer in task scope", ErrReassessmentInvalid, item.Surface)
		}
	}
	if len(assetIDs) == 0 {
		return nil
	}
	rows, err := tx.Query(`WITH `+covTargetCTE+`
SELECT id FROM target WHERE id = ANY($3::bigint[])`, taskID, expID, assetIDs)
	if err != nil {
		return err
	}
	defer rows.Close()
	inScope := make(map[int64]bool, len(assetIDs))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		inScope[id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range assetIDs {
		if !inScope[id] {
			return fmt.Errorf("%w: saved reassessment asset %d is no longer in task scope", ErrReassessmentInvalid, id)
		}
	}
	return nil
}

// RequestReassessment builds and persists a bounded reassessment plan. In
// coverage mode it also reopens matching completed frontier cells so the
// planner's normal frontier flow picks them up; goal-mode targets are returned
// in the plan for the server to turn into a planner hint.
func (s *AssetStore) RequestReassessment(taskID int64, reason string, limit int) (*ReassessmentPlan, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, ErrReassessmentInvalid
	}
	reason = NormalizeCoverageField(reason)
	if reason == "" {
		reason = "operator"
	}
	if utf8.RuneCountInString(reason) > MaxReassessmentReason {
		return nil, fmt.Errorf("%w: reason too long (max %d)", ErrReassessmentInvalid, MaxReassessmentReason)
	}
	if limit <= 0 {
		limit = DefaultReassessmentLimit
	}
	if limit > MaxReassessmentLimit {
		limit = MaxReassessmentLimit
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var mode string
	var expID int64
	var created time.Time
	if err := tx.QueryRow(`SELECT COALESCE(task_mode,'goal'), COALESCE(exploration_id,0), created_at
FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&mode, &expID, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: task not found", ErrReassessmentInvalid)
		}
		return nil, err
	}
	scopeMatcher, err := loadReassessmentScopeMatcher(tx, taskID, expID)
	if err != nil {
		return nil, err
	}
	baseline := created
	var rawPrev string
	prevErr := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, reassessmentPlanKey(taskID)).Scan(&rawPrev)
	if prevErr != nil && !errors.Is(prevErr, sql.ErrNoRows) {
		return nil, prevErr
	}
	var prevPlan *ReassessmentPlan
	if prevErr == nil {
		var prev ReassessmentPlan
		if json.Unmarshal([]byte(rawPrev), &prev) == nil && !prev.RequestedAt.IsZero() {
			prevPlan = &prev
			if len(prev.Items) > 0 && prev.HintID == 0 {
				if err := validateReassessmentPlanScope(tx, taskID, expID, prev.Items); err != nil {
					return nil, err
				}
				if _, _, err := s.WithTx(tx).RefreshFrontierFromTaskAssets(taskID); err != nil {
					return nil, err
				}
				return &prev, nil // pending handoff: reuse it instead of replacing selected work
			}
			baseline = prev.RequestedAt
		}
	}
	if _, _, err := s.WithTx(tx).RefreshFrontierFromTaskAssets(taskID); err != nil {
		return nil, err
	}
	omittedNewIDs := map[int64]bool{}
	if prevPlan != nil {
		for _, id := range prevPlan.OmittedNewAssetIDs {
			if id > 0 {
				omittedNewIDs[id] = true
			}
		}
	}
	omittedNewList := make([]int64, 0, len(omittedNewIDs))
	for id := range omittedNewIDs {
		omittedNewList = append(omittedNewList, id)
	}
	sort.Slice(omittedNewList, func(i, j int) bool { return omittedNewList[i] < omittedNewList[j] })

	followUp := map[string]bool{}
	frows, err := tx.Query(`SELECT DISTINCT lower(surface) FROM coverage_ledger WHERE task_id=$1 AND outcome=$2`, taskID, OutcomeNeedsFollowUp)
	if err != nil {
		return nil, err
	}
	for frows.Next() {
		var surface string
		if err := frows.Scan(&surface); err != nil {
			frows.Close()
			return nil, err
		}
		followUp[strings.ToLower(strings.TrimSpace(surface))] = true
	}
	if err := frows.Err(); err != nil {
		frows.Close()
		return nil, err
	}
	frows.Close()

	arows, err := tx.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, COALESCE(t.label,''),
       COALESCE(a.url,''), COALESCE(a.domain,''), COALESCE(a.created_at, to_timestamp(0)),
       (t.id = ANY($5::bigint[]) OR COALESCE(a.created_at, to_timestamp(0)) > $3 OR EXISTS (
          SELECT 1 FROM task_asset_links l
          WHERE l.task_id=$1 AND l.asset_id=a.id AND l.created_at > $3
       )) AS is_new
FROM target t JOIN assets a ON a.id=t.id
WHERE t.type IN ('subdomain','service','endpoint','app') AND COALESCE(t.label,'') <> ''
ORDER BY is_new DESC, a.created_at DESC, t.id
LIMIT $4`, taskID, expID, baseline, maxReassessmentScan, omittedNewList)
	if err != nil {
		return nil, err
	}
	var assets []reassessmentAssetRow
	for arows.Next() {
		var a reassessmentAssetRow
		if err := arows.Scan(&a.ID, &a.Type, &a.Label, &a.URL, &a.Domain, &a.Created, &a.IsNew); err != nil {
			arows.Close()
			return nil, err
		}
		assets = append(assets, a)
	}
	if err := arows.Err(); err != nil {
		arows.Close()
		return nil, err
	}
	arows.Close()

	crows, err := tx.Query(`WITH `+covTargetCTE+`
SELECT f.id, f.surface, f.risk_area, COALESCE(f.actor,''), COALESCE(f.vector,''), f.state,
       COALESCE(f.asset_id,0), COALESCE(a.type,''), COALESCE(a.url,''), COALESCE(a.domain,''),
       (a.id IS NOT NULL AND (a.id = ANY($5::bigint[]) OR COALESCE(a.created_at, to_timestamp(0)) > $3 OR EXISTS (
          SELECT 1 FROM task_asset_links l
          WHERE l.task_id=$1 AND l.asset_id=a.id AND l.created_at > $3
       ))) AS is_new
FROM coverage_frontier f
LEFT JOIN assets a ON a.id=f.asset_id
WHERE f.task_id=$1 AND f.state IN ('verified_clean','vulnerable') AND NOT f.requires_device
  AND (f.asset_id IS NULL OR f.asset_id IN (SELECT id FROM target))
ORDER BY f.updated_at ASC, f.id
LIMIT $4`, taskID, expID, baseline, maxReassessmentScan, omittedNewList)
	if err != nil {
		return nil, err
	}
	var cells []reassessmentCellRow
	for crows.Next() {
		var c reassessmentCellRow
		if err := crows.Scan(&c.ID, &c.Surface, &c.RiskArea, &c.Actor, &c.Vector, &c.State,
			&c.AssetID, &c.AssetType, &c.AssetURL, &c.Domain, &c.IsNew); err != nil {
			crows.Close()
			return nil, err
		}
		cells = append(cells, c)
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return nil, err
	}
	crows.Close()

	newAssets := 0
	importantEndpoints := 0
	cellCandidates := make([]reassessmentCandidate, 0, len(cells))
	cellSurfaces := map[string]bool{}
	for _, a := range assets {
		if a.IsNew {
			newAssets++
		}
	}
	for _, c := range cells {
		surface := NormalizeCoverageField(c.Surface)
		if surface == "" {
			continue
		}
		if c.AssetID == 0 && !scopeMatcher.allowsSurface(surface) {
			continue // asset-less legacy cell whose surface is no longer in current scope
		}
		assetType := assetTypeForSurface(surface, c.AssetType)
		score, reasons := reassessmentAssetScore(assetType, surface, c.IsNew, followUp[strings.ToLower(strings.TrimSpace(surface))])
		if c.State == FrontierStateVulnerable {
			score += 15
			reasons = append(reasons, "previous_vulnerable")
		} else {
			score += 5
			reasons = append(reasons, "previous_clean")
		}
		if !c.IsNew && score < 25 {
			continue
		}
		cellSurfaces[surface] = true
		cellCandidates = append(cellCandidates, reassessmentCandidate{
			item: ReassessmentItem{
				AssetID:       c.AssetID,
				Type:          assetType,
				Surface:       surface,
				URL:           c.AssetURL,
				Domain:        c.Domain,
				RiskArea:      c.RiskArea,
				Actor:         c.Actor,
				Vector:        c.Vector,
				Action:        ReassessmentReopenCell,
				New:           c.IsNew,
				PreviousState: c.State,
				Reason:        joinReassessmentReasons(reasons),
				Priority:      score,
			},
			score:  score,
			cellID: c.ID,
			isNew:  c.IsNew,
		})
	}

	assetCandidates := make([]reassessmentCandidate, 0, len(assets))
	for _, a := range assets {
		surface := NormalizeCoverageField(a.Label)
		if surface == "" {
			surface = strings.TrimSpace(a.URL)
		}
		if surface == "" {
			surface = strings.TrimSpace(a.Domain)
		}
		if surface == "" {
			continue
		}
		if cellSurfaces[surface] {
			continue // the completed frontier cell is the reassessment item
		}
		score, reasons := reassessmentAssetScore(a.Type, surface, a.IsNew, followUp[strings.ToLower(strings.TrimSpace(surface))])
		important := score >= 25
		if important && !a.IsNew {
			importantEndpoints++
		}
		if !a.IsNew && !important {
			continue
		}
		assetCandidates = append(assetCandidates, reassessmentCandidate{
			item: ReassessmentItem{
				AssetID:  a.ID,
				Type:     a.Type,
				Surface:  surface,
				URL:      a.URL,
				Domain:   a.Domain,
				Action:   ReassessmentTargetAsset,
				New:      a.IsNew,
				Reason:   joinReassessmentReasons(reasons),
				Priority: score,
			},
			score: score,
			isNew: a.IsNew,
		})
	}

	all := append(cellCandidates, assetCandidates...)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].score != all[j].score {
			return all[i].score > all[j].score
		}
		if all[i].isNew != all[j].isNew {
			return all[i].isNew
		}
		if all[i].item.Action != all[j].item.Action {
			return all[i].item.Action == ReassessmentReopenCell
		}
		if all[i].item.Surface != all[j].item.Surface {
			return all[i].item.Surface < all[j].item.Surface
		}
		if all[i].item.RiskArea != all[j].item.RiskArea {
			return all[i].item.RiskArea < all[j].item.RiskArea
		}
		return all[i].item.Actor < all[j].item.Actor
	})
	selected := all
	if len(selected) > limit {
		selected = selected[:limit]
	}
	selectedIDs := map[int64]bool{}
	for _, cand := range selected {
		if cand.item.AssetID > 0 {
			selectedIDs[cand.item.AssetID] = true
		}
	}
	nextOmittedNew := make([]int64, 0)
	for _, a := range assets {
		if a.IsNew && !selectedIDs[a.ID] {
			nextOmittedNew = append(nextOmittedNew, a.ID)
		}
	}
	plan := &ReassessmentPlan{
		TaskID:             taskID,
		RequestedAt:        time.Now().UTC(),
		BaselineAt:         baseline,
		Mode:               mode,
		Reason:             reason,
		NewAssets:          newAssets,
		ImportantEndpoints: importantEndpoints,
		Candidates:         len(all),
		Omitted:            len(all) - len(selected),
		OmittedNewAssetIDs: nextOmittedNew,
		Items:              make([]ReassessmentItem, 0, len(selected)),
	}
	for _, cand := range selected {
		if cand.item.Action == ReassessmentReopenCell && cand.cellID > 0 {
			res, err := tx.Exec(`UPDATE coverage_frontier
SET state='untested', intent_id=NULL, stagnation_count=0,
    last_stagnation_exchange_id='', last_stagnation_at=NULL, updated_at=now()
WHERE id=$1 AND task_id=$2 AND state IN ('verified_clean','vulnerable')`, cand.cellID, taskID)
			if err != nil {
				return nil, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				plan.Reopened++
			} else {
				continue
			}
		}
		plan.Items = append(plan.Items, cand.item)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(insertSettings+"($1,$2)"+updateSettings, reassessmentPlanKey(taskID), string(raw)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return plan, nil
}
