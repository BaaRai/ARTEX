// Package campaign holds the pure orchestration logic for multi-target
// campaigns (#2087): per-target scope validation, the confirmation summary,
// and the scheduler decision function. It has no database, network or LLM
// dependency; the server layer feeds it snapshots and executes its decisions
// through the existing task engine. See docs/campaigns.md.
package campaign

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Campaign statuses.
const (
	StatusDraft     = "draft"
	StatusRunning   = "running"
	StatusPaused    = "paused"
	StatusCancelled = "cancelled"
	StatusCompleted = "completed"
)

// Target states. Terminal campaign states are done, blocked, failed,
// cancelled and budget_exceeded: the campaign never admits them again
// (individual task control still works on their tasks).
const (
	TargetPending        = "pending"
	TargetBlocked        = "blocked"
	TargetRunning        = "running"
	TargetPaused         = "paused" // paused by the campaign, resumable by it
	TargetBudgetExceeded = "budget_exceeded"
	TargetFailed         = "failed"
	TargetCancelled      = "cancelled"
	TargetDone           = "done"
)

// Pause reasons recorded on the campaign.
const (
	PauseReasonOperator       = "operator"
	PauseReasonCampaignBudget = "campaign_budget"
)

// MaxTargets bounds one campaign so a single create request cannot fan out
// into an unbounded number of tasks.
const MaxTargets = 100

// Settings is the shared posture + orchestration + budgets of a campaign.
// Budgets are cost micro-units (1_000_000 = 1.00, as in llm_usage cost
// accounting); 0 means no cap.
type Settings struct {
	StaggerSeconds        int
	MaxConcurrent         int
	PerTargetBudgetMicros int64
	CampaignBudgetMicros  int64
}

// Validate checks the shared settings. Defaults are applied by the caller;
// here every value must already be sane.
func (s Settings) Validate() error {
	switch {
	case s.StaggerSeconds < 0 || s.StaggerSeconds > 86400:
		return fmt.Errorf("stagger_seconds must be 0-86400")
	case s.MaxConcurrent < 1 || s.MaxConcurrent > MaxTargets:
		return fmt.Errorf("max_concurrent must be 1-%d", MaxTargets)
	case s.PerTargetBudgetMicros < 0:
		return fmt.Errorf("per_target_budget_micros must be >= 0")
	case s.CampaignBudgetMicros < 0:
		return fmt.Errorf("campaign_budget_micros must be >= 0")
	case s.PerTargetBudgetMicros > 0 && s.CampaignBudgetMicros > 0 &&
		s.PerTargetBudgetMicros > s.CampaignBudgetMicros:
		return fmt.Errorf("per-target budget exceeds the campaign ceiling")
	}
	return nil
}

// Scope is one target's validated exact-host scope. Kind is "subdomain"
// (exact hostname, never widened to a root domain) or "ip" (single host,
// never a CIDR range) — the same two kinds the initial-scope seeding accepts.
type Scope struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// ValidateTarget parses one operator-typed target into its exact-host scope.
// Accepted forms: a hostname, a single IP, host:port, [ipv6]:port, or an
// http(s) URL (host extracted). Wildcards, CIDR ranges, localhost aliases,
// userinfo and anything with whitespace are refused. A refusal blocks only
// this target; it never widens or affects a sibling.
func ValidateTarget(raw string) (Scope, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return Scope{}, fmt.Errorf("target is empty")
	}
	if strings.ContainsAny(v, " \t\r\n") {
		return Scope{}, fmt.Errorf("target contains whitespace")
	}
	host := v
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil {
			return Scope{}, fmt.Errorf("target is not a valid URL")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return Scope{}, fmt.Errorf("target URL scheme must be http or https")
		}
		if u.User != nil {
			return Scope{}, fmt.Errorf("target URL must not carry credentials")
		}
		host = u.Host
		if host == "" {
			return Scope{}, fmt.Errorf("target URL has no host")
		}
	}
	if strings.Contains(host, "/") {
		return Scope{}, fmt.Errorf("target must be one exact host, not a CIDR range or path")
	}
	if strings.Contains(host, "*") {
		return Scope{}, fmt.Errorf("wildcard targets are not allowed; name each host explicitly")
	}
	if strings.ContainsAny(host, "@%\\") {
		return Scope{}, fmt.Errorf("target host contains invalid characters")
	}
	// Strip a trailing :port (host:port / [ipv6]:port); bare IPv6 has no port.
	if h, port, err := net.SplitHostPort(host); err == nil {
		if port == "" {
			return Scope{}, fmt.Errorf("target port is empty")
		}
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return Scope{}, fmt.Errorf("target host is empty")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return Scope{Kind: "ip", Value: addr.Unmap().String()}, nil
	}
	domain := strings.TrimSuffix(strings.ToLower(host), ".")
	if domain == "localhost" || strings.HasSuffix(domain, ".localhost") ||
		domain == "localdomain" || strings.HasSuffix(domain, ".localdomain") {
		return Scope{}, fmt.Errorf("localhost targets are not allowed")
	}
	if !validHostname(domain) {
		return Scope{}, fmt.Errorf("target is not a valid hostname")
	}
	return Scope{Kind: "subdomain", Value: domain}, nil
}

func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
			if !ok || (c == '-' && (i == 0 || i == len(label)-1)) {
				return false
			}
		}
	}
	// The last label must not be all-numeric (that is a malformed IP, not a name).
	last := h[strings.LastIndexByte(h, '.')+1:]
	for _, c := range last {
		if c < '0' || c > '9' {
			return true
		}
	}
	return false
}

// TargetPlan is one target's line in the confirmation summary.
type TargetPlan struct {
	Target            string `json:"target"`
	Scope             *Scope `json:"scope,omitempty"`
	Valid             bool   `json:"valid"`
	Error             string `json:"error,omitempty"`
	BudgetMicros      int64  `json:"budget_micros"`
	DuplicateOfTarget string `json:"duplicate_of,omitempty"`
}

// Plan is the confirmation summary shown before anything starts: every
// target with its scope and budget, plus the shared settings. Building a
// plan creates nothing.
type Plan struct {
	Targets              []TargetPlan `json:"targets"`
	ValidCount           int          `json:"valid_count"`
	BlockedCount         int          `json:"blocked_count"`
	Settings             Settings     `json:"settings"`
	MaxSpendMicros       int64        `json:"max_spend_micros"` // 0 = uncapped somewhere
	EstimatedDurationSec int          `json:"estimated_stagger_span_seconds"`
}

// BuildPlan validates every target independently. An invalid or duplicate
// target is marked blocked in its own line; valid siblings are unaffected.
func BuildPlan(targets []string, s Settings) (Plan, error) {
	if err := s.Validate(); err != nil {
		return Plan{}, err
	}
	if len(targets) == 0 {
		return Plan{}, fmt.Errorf("at least one target is required")
	}
	if len(targets) > MaxTargets {
		return Plan{}, fmt.Errorf("at most %d targets per campaign", MaxTargets)
	}
	plan := Plan{Settings: s}
	seen := map[string]string{} // scope key -> first raw target
	for _, raw := range targets {
		line := TargetPlan{Target: strings.TrimSpace(raw), BudgetMicros: s.PerTargetBudgetMicros}
		scope, err := ValidateTarget(raw)
		if err != nil {
			line.Error = err.Error()
			plan.BlockedCount++
			plan.Targets = append(plan.Targets, line)
			continue
		}
		key := scope.Kind + "=" + scope.Value
		if first, dup := seen[key]; dup {
			line.Scope = &scope
			line.DuplicateOfTarget = first
			line.Error = "duplicate of an earlier target in this campaign"
			plan.BlockedCount++
			plan.Targets = append(plan.Targets, line)
			continue
		}
		seen[key] = line.Target
		line.Scope = &scope
		line.Valid = true
		plan.ValidCount++
		plan.Targets = append(plan.Targets, line)
	}
	if plan.ValidCount == 0 {
		return plan, fmt.Errorf("no valid target in the campaign")
	}
	plan.RecalculateEstimates()
	return plan, nil
}

// RecalculateEstimates recomputes the derived summary fields from the
// current ValidCount. Callers that block further targets after BuildPlan
// (the server's per-target goal gate) must call it again so the
// confirmation summary never prices or staggers targets that will not run.
func (p *Plan) RecalculateEstimates() {
	// Worst-case spend: the campaign ceiling when set, else the sum of the
	// per-target budgets (0 when either level is uncapped).
	p.MaxSpendMicros = 0
	switch {
	case p.Settings.CampaignBudgetMicros > 0:
		p.MaxSpendMicros = p.Settings.CampaignBudgetMicros
	case p.Settings.PerTargetBudgetMicros > 0:
		p.MaxSpendMicros = p.Settings.PerTargetBudgetMicros * int64(p.ValidCount)
	}
	p.EstimatedDurationSec = 0
	if p.ValidCount > 1 {
		p.EstimatedDurationSec = p.Settings.StaggerSeconds * (p.ValidCount - 1)
	}
}

// TargetSnapshot is the scheduler's view of one target at tick time.
type TargetSnapshot struct {
	ID         int64
	State      string
	TaskID     int64 // 0 = no task yet (or task deleted)
	TaskStatus string
	TaskPaused bool // paused individually by the operator (or queued)
	// PausePending: a campaign stop (or its local process cleanup) is
	// unfinished. The task may already read paused, but it keeps its
	// concurrency slot until the stop actually completes.
	PausePending bool
	SpendMicros  int64
}

// Snapshot is the scheduler's view of one campaign at tick time.
type Snapshot struct {
	Status         string
	Settings       Settings
	LastAdmittedAt time.Time // zero = nothing admitted yet
	Targets        []TargetSnapshot
}

// Action kinds the scheduler can decide.
const (
	ActionAdmit            = "admit"              // create+launch (pending) or resume (paused)
	ActionPauseBudget      = "pause_budget"       // per-target budget reached
	ActionPauseCampaignCap = "pause_campaign_cap" // campaign ceiling reached: pause this target
	ActionComplete         = "complete"           // every target terminal
)

// Action is one scheduler decision for one target (TargetID 0 = campaign).
type Action struct {
	Kind     string
	TargetID int64
}

// Decide is the pure scheduler: given a snapshot and the current time it
// returns the actions to execute this tick, in execution order (budget
// pauses first, then admissions, then completion). It never admits past the
// concurrency cap or inside the stagger window, never lets one target's
// state block a sibling, and stops all admission once the campaign ceiling
// is reached (the caller then pauses the campaign itself).
func Decide(snap Snapshot, now time.Time) []Action {
	if snap.Status != StatusRunning {
		return nil
	}
	var actions []Action

	// Campaign ceiling: aggregate spend of every target that ever ran.
	if snap.Settings.CampaignBudgetMicros > 0 {
		var total int64
		for _, t := range snap.Targets {
			total += t.SpendMicros
		}
		if total >= snap.Settings.CampaignBudgetMicros {
			for _, t := range snap.Targets {
				// Every active attached task is paused at the ceiling,
				// including one the operator resumed individually past its
				// per-target budget (budget_exceeded) or past a campaign
				// pause: the individual override covers the per-target
				// budget, never the campaign ceiling.
				if t.TaskID > 0 && !t.TaskPaused && !isTerminalTask(t.TaskStatus) &&
					t.State != TargetDone && t.State != TargetFailed && t.State != TargetCancelled {
					actions = append(actions, Action{Kind: ActionPauseCampaignCap, TargetID: t.ID})
				}
			}
			return actions // no admission past the ceiling
		}
	}

	running := 0
	for _, t := range snap.Targets {
		// An unfinished campaign stop retains its slot: the pause may
		// have persisted while its local cleanup failed, so the task
		// reads paused while its processes may still be alive. Admitting
		// a sibling here would exceed max_concurrent in effect; the
		// scheduler retry releases the slot once cleanup succeeds.
		if t.PausePending && t.TaskID > 0 && !isTerminalTask(t.TaskStatus) {
			running++
			continue
		}
		// A campaign-paused target that already exhausted its per-target
		// budget (paused by the operator before the budget tick ran) is
		// marked budget_exceeded instead of being readmitted on resume.
		if t.State == TargetPaused && t.TaskID > 0 && t.TaskPaused &&
			!isTerminalTask(t.TaskStatus) &&
			snap.Settings.PerTargetBudgetMicros > 0 &&
			t.SpendMicros >= snap.Settings.PerTargetBudgetMicros {
			actions = append(actions, Action{Kind: ActionPauseBudget, TargetID: t.ID})
			continue
		}
		// A target whose task is active outside the running state — resumed
		// individually past a campaign pause or past its per-target budget
		// (budget_exceeded) — still occupies a concurrency slot. Counting
		// it neither readmits it nor undoes the individual override; it
		// only stops a sibling from being admitted past the cap.
		if t.State != TargetRunning && t.TaskID > 0 && !t.TaskPaused && !isTerminalTask(t.TaskStatus) {
			running++
			continue
		}
		if t.State != TargetRunning || isTerminalTask(t.TaskStatus) {
			continue
		}
		// Per-target budget: pause only this target; siblings continue.
		if snap.Settings.PerTargetBudgetMicros > 0 &&
			t.SpendMicros >= snap.Settings.PerTargetBudgetMicros && !t.TaskPaused {
			actions = append(actions, Action{Kind: ActionPauseBudget, TargetID: t.ID})
			continue
		}
		if !t.TaskPaused {
			running++
		}
	}

	// Admission: stagger gate first, then the concurrency cap. At most one
	// admission per stagger window; with stagger 0 the cap alone governs.
	stagger := time.Duration(snap.Settings.StaggerSeconds) * time.Second
	admitted := 0
	for _, t := range snap.Targets {
		if running+admitted >= snap.Settings.MaxConcurrent {
			break
		}
		if t.State != TargetPending && t.State != TargetPaused {
			continue
		}
		if t.TaskID > 0 && !t.TaskPaused && !isTerminalTask(t.TaskStatus) {
			continue // already running via individual control
		}
		if t.TaskID > 0 && snap.Settings.PerTargetBudgetMicros > 0 &&
			t.SpendMicros >= snap.Settings.PerTargetBudgetMicros {
			continue // exhausted: marked budget_exceeded above, never readmitted
		}
		if stagger > 0 {
			last := snap.LastAdmittedAt
			if admitted > 0 {
				break // one admission per window
			}
			if !last.IsZero() && now.Before(last.Add(stagger)) {
				break
			}
		}
		actions = append(actions, Action{Kind: ActionAdmit, TargetID: t.ID})
		admitted++
	}

	if len(actions) == 0 && allTerminal(snap.Targets) {
		actions = append(actions, Action{Kind: ActionComplete})
	}
	return actions
}

func isTerminalTask(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

func allTerminal(targets []TargetSnapshot) bool {
	if len(targets) == 0 {
		return false
	}
	for _, t := range targets {
		if t.PausePending && t.TaskID > 0 && !isTerminalTask(t.TaskStatus) {
			return false // a deferred stop is still unfinished work
		}
		switch t.State {
		case TargetDone, TargetBlocked, TargetFailed, TargetCancelled:
		case TargetBudgetExceeded:
			// Not complete while an individually resumed task still runs.
			if t.TaskID > 0 && !t.TaskPaused && !isTerminalTask(t.TaskStatus) {
				return false
			}
		case TargetRunning:
			if !isTerminalTask(t.TaskStatus) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
