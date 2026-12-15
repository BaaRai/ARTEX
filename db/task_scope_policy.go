package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Decision sources recorded in task_scope.decision_source. They mirror the
// vocabulary intercept_pending already uses, so every approval in the platform
// names who decided it instead of carrying a bare boolean.
const (
	// ScopeDecisionUnset is a coverage-only row: nobody approved it, so it never
	// reaches the egress proxy.
	ScopeDecisionUnset = ""
	// ScopeDecisionHuman is an authenticated operator approve in the UI/API.
	ScopeDecisionHuman = "human"
	// ScopeDecisionRule is a deterministic policy verdict. It is attributable to
	// code, not to a person, so it must stay narrow and reproducible.
	ScopeDecisionRule = "rule"
	// ScopeDecisionModel is an LLM judgement.
	ScopeDecisionModel = "model"
	// ScopeDecisionSystem is a machine transition such as an expiry or timeout.
	ScopeDecisionSystem = "system"
)

// ScopeDecidedByRuleTarget is the decided_by value written when the goal-target
// policy approves a row, so an auditor can tell policy grants from human ones.
const ScopeDecidedByRuleTarget = "policy:task-goal-target"

// ScopePolicy is the outcome of evaluating a scope row against deterministic
// rules. Approve=false leaves the row coverage-only.
type ScopePolicy struct {
	Approve   bool
	Source    string
	DecidedBy string
	Reason    string
}

// evaluateTaskGoalScopePolicy decides whether a scope row may be auto-approved
// because the task's own goal already names it.
//
// The rule is deliberately narrow. It approves only the exact target the
// operator wrote into the task goal -- one IP, one CIDR, or one domain -- and
// never widens to a parent, a sibling, or a company. A task whose goal says
// 14.139.159.176/32 approves that /32 and nothing else.
//
// Residual risk, stated plainly: the goal is operator-entered for tasks created
// in the UI, but an orchestration tool can write the goal too. An agent that
// writes its own goal could therefore name a target and receive a 'rule'
// approval. That is why every such grant records decision_source='rule' and
// decided_by='policy:task-goal-target': a widened goal is visible in the audit
// trail rather than silent. Operators who do not want this can disable it with
// the task_scope_policy_v1 setting.
func (d *DB) evaluateTaskGoalScopePolicy(taskID int64, ts TaskScope) (ScopePolicy, error) {
	if taskID <= 0 {
		return ScopePolicy{}, nil
	}
	if d == nil {
		return ScopePolicy{}, nil
	}
	enabled, err := d.scopePolicyEnabled()
	if err != nil || !enabled {
		return ScopePolicy{}, err
	}
	var goal string
	if err := d.QueryRow(`SELECT goal FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&goal); err != nil {
		return ScopePolicy{}, nil // unknown task: no policy approval
	}
	if strings.TrimSpace(goal) == "" {
		return ScopePolicy{}, nil
	}
	granted, matched := goalGrantsScope(goal, ts)
	if !granted {
		return ScopePolicy{}, nil
	}
	return ScopePolicy{
		Approve:   true,
		Source:    ScopeDecisionRule,
		DecidedBy: ScopeDecidedByRuleTarget,
		Reason:    fmt.Sprintf("auto-approved by policy: the task goal names this target (%s)", matched),
	}, nil
}

// scopePolicyEnabled reads the task_scope_policy_v1 setting. Absent means
// enabled, matching the product intent that a task's own declared target works
// without an extra click; an explicit "off" disables the whole rule.
func (d *DB) scopePolicyEnabled() (bool, error) {
	var raw string
	err := d.QueryRow(`SELECT COALESCE(value,'') FROM settings WHERE key='task_scope_policy_v1'`).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off", "false", "0", "disabled":
		return false, nil
	}
	return true, nil
}

// goalGrantsScope reports whether goal already declares ts, and returns the
// goal token that matched so the reason can quote it.
//
// A row qualifies only when the goal names it exactly:
//   - ip/cidr    : the goal must contain a host CIDR equal to the row's net, or a
//     CIDR that contains it (e.g. goal 10.0.0.0/24 approves 10.0.0.7/32).
//   - root_domain: the goal must name the row's domain.
//   - subdomain  : the goal must name it, or a parent domain of it.
//
// Anything else -- company, icp, keyword, or a target the goal never mentions --
// is left coverage-only.
func goalGrantsScope(goal string, ts TaskScope) (bool, string) {
	cidrs, hosts, domains := parseGoalTargets(goal)
	switch ts.Kind {
	case "ip", "cidr":
		if ts.Net == "" {
			return false, ""
		}
		want, err := netip.ParsePrefix(ts.Net)
		if err != nil {
			return false, ""
		}
		for _, p := range cidrs {
			if p == want {
				return true, want.String()
			}
			// Approve only inside a declared range, never a wider request than it.
			if p.Contains(want.Addr()) && p.Bits() <= want.Bits() {
				return true, p.String()
			}
		}
		for _, h := range hosts {
			if want.Bits() == want.Addr().BitLen() && want.Addr() == h {
				return true, h.String()
			}
		}
		return false, ""
	case "root_domain", "subdomain":
		want := strings.ToLower(strings.TrimSpace(ts.Domain))
		if want == "" {
			return false, ""
		}
		for _, dom := range domains {
			if dom == want || strings.HasSuffix(want, "."+dom) {
				return true, dom
			}
		}
		return false, ""
	default:
		return false, ""
	}
}

// parseGoalTargets extracts the network targets a goal text names: single
// hosts, CIDR ranges, and domains (including the host of a URL).
func parseGoalTargets(goal string) (cidrs []netip.Prefix, hosts []netip.Addr, domains []string) {
	seenCIDR := map[string]bool{}
	seenHost := map[string]bool{}
	seenDom := map[string]bool{}
	addCIDR := func(p netip.Prefix) {
		if k := p.String(); !seenCIDR[k] {
			seenCIDR[k] = true
			cidrs = append(cidrs, p)
		}
	}
	addHost := func(a netip.Addr) {
		if k := a.String(); !seenHost[k] {
			seenHost[k] = true
			hosts = append(hosts, a)
		}
	}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(d), "*."), "."))
		if d == "" || !strings.Contains(d, ".") || strings.ContainsAny(d, " /@") {
			return
		}
		// A bare IP is handled by the host/CIDR path, not as a domain.
		if _, err := netip.ParseAddr(d); err == nil {
			return
		}
		if !seenDom[d] {
			seenDom[d] = true
			domains = append(domains, d)
		}
	}

	for _, f := range strings.Fields(goal) {
		tok := strings.Trim(f, "`'\"()[]<>,;")
		tok = strings.TrimRight(tok, ".,;:!?")
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			if p, err := netip.ParsePrefix(tok); err == nil {
				if p.Addr().Is4() && p.Bits() == 32 {
					addHost(p.Addr())
				} else if p.Addr().Is6() && p.Bits() == 128 {
					addHost(p.Addr())
				} else {
					addCIDR(p)
				}
				continue
			}
		}
		if a, err := netip.ParseAddr(tok); err == nil {
			addHost(a)
			continue
		}
		// URL or bare host, possibly with a port or path.
		if host, ok := hostOfToken(tok); ok {
			if a, err := netip.ParseAddr(host); err == nil {
				addHost(a)
				continue
			}
			addDom(host)
		}
	}
	return cidrs, hosts, domains
}

// hostOfToken pulls the host out of a URL, host:port, [v6]:port, or bare host.
func hostOfToken(tok string) (string, bool) {
	t := tok
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		return "", false
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h, h != ""
	}
	// Strip a trailing :port only when what precedes it is not an IPv6 address.
	if i := strings.LastIndex(t, ":"); i > 0 && !strings.Contains(t[:i], ":") {
		if _, err := netip.ParseAddr(t[:i]); err == nil {
			return t[:i], true
		}
		t = t[:i]
	}
	t = strings.Trim(t, "[]")
	return t, t != ""
}

// ScopeDecisionAutonomous marks a row granted by autonomous mode rather than by
// a human or by the narrow goal-target rule. It is the riskiest decision source,
// so it gets its own name: an auditor reading task_scope can see at a glance
// that an engagement ran unattended.
const ScopeDecisionAutonomous = "autonomous"

// ScopeDecidedByAutonomous is the decided_by value written for a grant made by
// autonomous mode, so the audit trail names the switch that allowed it.
const ScopeDecidedByAutonomous = "policy:autonomous-mode"

// SettingAutonomousMode is the settings key that arms autonomous mode. Unlike
// the goal-target policy, this one is OFF unless explicitly switched on: free
// mode removes the operator from the loop, so it must be a deliberate act.
const SettingAutonomousMode = "autonomous_mode_v1"

// AutonomousModeEnabled reports whether free mode is armed.
//
// Absent, empty, or anything other than a truthy value means off. Only an
// explicit "on"/"true"/"1"/"enabled" arms it, so a typo or a half-written
// migration can never silently run an engagement unattended.
func (d *DB) AutonomousModeEnabled() bool {
	if d == nil {
		return false
	}
	var raw string
	if err := d.QueryRow(`SELECT COALESCE(value,'') FROM settings WHERE key=$1`, SettingAutonomousMode).Scan(&raw); err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "enabled", "yes":
		return true
	}
	return false
}
