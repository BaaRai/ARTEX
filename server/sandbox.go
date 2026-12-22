package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	CancelExec(ctx context.Context, taskID, execID string) error
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// pauseTaskForSandboxFailure shares the task-control transition so runtime, UI
// and persisted pause state agree. Deletion/terminal guards still apply.
func (s *Server) pauseTaskForSandboxFailure(taskID string, runnerErr error) {
	task, ok := s.m.Task(taskID)
	if !ok {
		return
	}
	if errors.Is(runnerErr, context.DeadlineExceeded) {
		// A runner transport timeout says nothing about the task deadline:
		// the caller skips this callback once the task context is done, so a
		// deadline from the runner means the runner is unavailable.
		log.Printf("[sandbox] runner transport timeout for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	} else {
		log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	}
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		log.Printf("[sandbox] task %s pause: %v", taskID, err)
	}
}

// SettingSandboxMode is the persisted sandbox execution mode ("required" or
// "off"). An operator sets it from the settings page instead of the deployment
// env file; it takes precedence over ARTEX_SANDBOX at startup. The running
// process keeps its mode until it restarts, because the mode is read
// unsynchronized throughout a task's lifetime.
const SettingSandboxMode = "sandbox_mode"

// SandboxModeFromSetting returns the stored mode when it is valid. A read
// error is returned as such, never folded into "not set": a saved required mode
// must not silently fall back to ARTEX_SANDBOX=off because the read failed.
func SandboxModeFromSetting(pg *db.DB) (string, bool, error) {
	if pg == nil {
		return "", false, nil
	}
	v, ok, err := pg.GetSetting(SettingSandboxMode)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, nil
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v != sandbox.ModeRequired && v != sandbox.ModeOff {
		return "", false, nil
	}
	return v, true, nil
}

// sandboxModeSettingValue is the stored sandbox mode for the settings payload
// ("" when never set, so the UI can show the effective env/default value). A
// read error degrades to "" here: the settings page is a display, not the
// startup decision.
func sandboxModeSettingValue(pg *db.DB) string {
	v, _, _ := SandboxModeFromSetting(pg)
	return v
}

// EffectiveSandboxMode resolves the startup mode: the persisted setting, else
// the environment (ARTEX_SANDBOX, unset = required), else the secure default.
func EffectiveSandboxMode(envMode, stored string, hasStored bool) string {
	if hasStored {
		switch stored {
		case sandbox.ModeRequired, sandbox.ModeOff:
			return stored
		}
	}
	if envMode == sandbox.ModeOff {
		return sandbox.ModeOff
	}
	return sandbox.ModeRequired
}

// WithSandbox configures the panel's sandbox execution mode ("required" or "off")
// and its artex-runner client (CONTRACT.md §6).
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when ARTEX_SANDBOX=off
// is explicitly selected (CONTRACT.md §6).
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (ARTEX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task artex-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// checkSandboxReady verifies artex-runner is reachable and connected to Docker
// before starting a task in ARTEX_SANDBOX=required mode.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	}
	if !h.OK || !h.Docker {
		return fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	}
	return nil
}

// Kill stops commands but keeps the worker's bind/subPath mount and proxy alive.
// Directory staging needs Delete to finish first; an uncertain cleanup must
// leave the task files untouched so the operation can be retried.
func (s *Server) releaseTaskSandbox(ctx context.Context, taskID string) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("release task %s sandbox: %w", taskID, sandbox.ErrRunnerUnavailable)
	}
	// Kubernetes cleanup waits for both worker and proxy Pod deletion.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if _, err := s.sandboxClient.Delete(ctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		return fmt.Errorf("release task %s sandbox: %w", taskID, err)
	}
	return nil
}

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	// A policy error clears the initial grants. Refreshes also return the
	// error so callers can distinguish an unavailable policy from an empty one.
	info, _ := taskSandboxRunInfoChecked(pg, dataDir, taskID)
	info.RefreshPolicy = func(ctx context.Context) (agent.SandboxRunInfo, error) {
		if err := ctx.Err(); err != nil {
			return agent.SandboxRunInfo{}, err
		}
		return taskSandboxRunInfoChecked(pg, dataDir, taskID)
	}
	info.RefreshScope = func(ctx context.Context) ([]string, []string, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		fresh, err := taskSandboxRunInfoChecked(pg, dataDir, taskID)
		if err != nil {
			return nil, nil, err
		}
		return fresh.ScopeDomains, fresh.ScopeCIDRs, nil
	}
	info.PinPathGrants = func(ctx context.Context) ([]sandbox.PathGrant, func(), error) {
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if pg == nil || err != nil || tid <= 0 {
			return nil, nil, errors.New("missing task path policy")
		}
		return pg.PinTaskPathGrants(ctx, tid)
	}
	info.ResolveDeny = func(ctx context.Context) ([]sandbox.DenyRule, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fresh, err := taskSandboxRunInfoChecked(pg, dataDir, taskID)
		if err != nil {
			return nil, err
		}
		return fresh.DenyRules, nil
	}
	info.NetworkAccessRules = func(ctx context.Context) ([]db.AssetInterceptRule, error) {
		if pg == nil {
			return nil, errors.New("no database")
		}
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || tid <= 0 {
			return nil, fmt.Errorf("invalid task id %q", taskID)
		}
		var enabled bool
		if err := pg.QueryRowContext(ctx, `SELECT target_gate FROM tasks WHERE id=$1`, tid).Scan(&enabled); err != nil {
			return nil, err
		}
		// Declarations must not ask an operator to approve an explicitly blocked
		// destination even when runtime target-gate enforcement is disabled.
		rules, err := pg.ListAssetInterceptRules()
		if err != nil {
			return nil, err
		}
		block, _, err := pg.Assets().TaskInterceptRulesSplit(tid)
		if err != nil {
			return nil, err
		}
		return append(rules, block...), nil
	}
	info.NetworkAllowRules = func(ctx context.Context) ([]db.AssetInterceptRule, error) {
		if pg == nil {
			return nil, errors.New("no database")
		}
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || tid <= 0 {
			return nil, fmt.Errorf("invalid task id %q", taskID)
		}
		_, allow, err := pg.Assets().TaskInterceptRulesSplit(tid)
		return allow, err
	}
	return info
}

// taskSandboxRunInfoChecked is taskSandboxRunInfo plus the read errors it met.
// The returned scope is the same either way; a caller that persists the scope
// (the egress-guard export) uses the error to refuse a partial result.
func taskSandboxRunInfoChecked(pg *db.DB, dataDir, taskID string) (agent.SandboxRunInfo, error) {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info, errors.New("no database")
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info, fmt.Errorf("invalid task id %q", taskID)
	}
	unlockPolicy := db.RLockEgressPolicy()
	defer unlockPolicy()
	info.PolicyRevision = db.CurrentEgressPolicyRev()
	var errs []error
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		// The "=" marker is produced only for an exact_host row. A suffix
		// value that starts with it is dropped, so it cannot be read as an
		// exact grant. A suffix that merely contains "=" stays here: the
		// overlay still rejects it when it is not a hostname.
		if d == "" || strings.HasPrefix(d, "=") {
			return
		}
		if !seenDom[d] {
			seenDom[d] = true
			info.ScopeDomains = append(info.ScopeDomains, d)
		}
	}
	addCIDR := func(c string) {
		c = strings.TrimSpace(c)
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			info.ScopeCIDRs = append(info.ScopeCIDRs, c)
		}
	}
	// addExact records one hostname. The leading "=" tells the egress policy
	// to match that name only. A value that is not a single host is dropped,
	// so a target approval cannot widen into a suffix.
	addExact := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d == "" || strings.ContainsAny(d, "*= \t") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
			return
		}
		marked := "=" + d
		if !seenDom[marked] {
			seenDom[marked] = true
			info.ScopeDomains = append(info.ScopeDomains, marked)
		}
	}
	seenDeny := map[string]bool{}
	ignoredDenyKinds := 0
	addDeny := func(r db.AssetInterceptRule) {
		if !r.Enabled {
			return
		}
		// Apply the same validation as the write path to older stored rules.
		req := assetInterceptRuleReq{Kind: r.Kind, Pattern: r.Pattern}
		if err := validateAssetInterceptRuleReq(&req); err != nil {
			errs = append(errs, fmt.Errorf("deny rule %d: %w", r.ID, err))
			return
		}
		switch req.Kind {
		case "exact_url", "fuzzy_url", "fuzzy_ip":
			// URL and fuzzy-IP rules remain enforced by the target gate; they have
			// no safe L3/L4 representation for a raw socket policy.
			ignoredDenyKinds++
			return
		}
		key := req.Kind + "\x00" + req.Pattern
		if seenDeny[key] {
			return
		}
		seenDeny[key] = true
		info.DenyRules = append(info.DenyRules, sandbox.DenyRule{Kind: req.Kind, Pattern: req.Pattern})
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, dom, netStr, val string
			var compID int64
			if err := rows.Scan(&kind, &dom, &netStr, &val, &compID); err != nil {
				errs = append(errs, fmt.Errorf("task_scope: %w", err))
			} else {
				switch kind {
				case "company":
					if compID > 0 && !seenComp[compID] {
						seenComp[compID] = true
						companyIDs = append(companyIDs, compID)
					}
				case "domain", "root_domain", "subdomain":
					if dom != "" {
						addDom(dom)
					} else {
						addDom(val)
					}
				case "exact_host":
					if dom != "" {
						addExact(dom)
					} else {
						addExact(val)
					}
				case "cidr", "ip", "ip_range":
					if netStr != "" {
						addCIDR(netStr)
					} else {
						addCIDR(val)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			errs = append(errs, fmt.Errorf("task_scope: %w", err))
		}
	} else {
		errs = append(errs, fmt.Errorf("task_scope: %w", err))
	}
	// Company grants are frozen at operator-approval time in task_scope_egress.
	// Reading live company_scope/assets here let the planner's add_company_scope
	// widen an approved task's egress without a new operator decision.
	for _, cid := range companyIDs {
		entries, err := pg.CompanyEgressForTask(tid, cid)
		if err != nil {
			errs = append(errs, fmt.Errorf("task_scope_egress: %w", err))
			continue
		}
		for _, e := range entries {
			switch e.Kind {
			case "domain":
				addDom(e.Value)
			case "cidr":
				addCIDR(e.Value)
			}
		}
	}
	// Read both actions in one query so a concurrent edit cannot split the
	// task's allow and block decisions across two different snapshots.
	if block, allow, err := pg.Assets().TaskInterceptRulesSplit(tid); err == nil {
		for _, r := range allow {
			if !r.Enabled {
				continue
			}
			switch r.Kind {
			case "exact_domain", "domain_suffix":
				addDom(r.Pattern)
			case "cidr", "exact_ip":
				addCIDR(r.Pattern)
			}
		}
		for _, r := range block {
			addDeny(r)
		}
	} else {
		errs = append(errs, fmt.Errorf("task_intercept_rules: %w", err))
	}
	// Global asset rules are blocks by definition. Task-level block rules must
	// reach the same egress policy as the target gate; otherwise worker sockets
	// can bypass an operator's deny rule (#802).
	if rules, err := pg.ListAssetInterceptRules(); err == nil {
		for _, r := range rules {
			addDeny(r)
		}
	} else {
		log.Printf("[sandbox] task %s: read global block rules: %v", taskID, err)
		errs = append(errs, fmt.Errorf("asset_intercept_rules: %w", err))
	}
	if len(errs) != 0 {
		// The initial caller can use this value without consulting the error.
		// Never expose partial grants if reading or validating the policy failed.
		info.ScopeDomains = nil
		info.ScopeCIDRs = nil
	} else {
		// De-duplicate domains by containment: the egress policy matches
		// domain suffixes, so api.example.com adds nothing next to example.com.
		// Keep narrow CIDRs intact until backend filtering (e.g. Kubernetes
		// scopeForCluster) runs, so dropping a wide covering prefix cannot
		// discard a valid narrower CIDR. The DB rows stay for audit.
		info.ScopeDomains = dedupeDomainsByContainment(info.ScopeDomains)
	}
	if ignoredDenyKinds > 0 {
		log.Printf("[sandbox] task %s: %d block rule(s) have no network-layer equivalent; target gate still enforces them", taskID, ignoredDenyKinds)
	}
	sort.Slice(info.DenyRules, func(i, j int) bool {
		if info.DenyRules[i].Kind != info.DenyRules[j].Kind {
			return info.DenyRules[i].Kind < info.DenyRules[j].Kind
		}
		return info.DenyRules[i].Pattern < info.DenyRules[j].Pattern
	})
	return info, errors.Join(errs...)
}

// dedupeDomainsByContainment drops a domain already covered by an ancestor in
// the list (api.example.com next to example.com), keeping the original order.
// Normalization (lowercase, leading dot/*.) happened in addDom.
func dedupeDomainsByContainment(domains []string) []string {
	out := make([]string, 0, len(domains))
	for i, d := range domains {
		covered := false
		for j, other := range domains {
			if i == j || other == "" || other == d {
				continue
			}
			if strings.HasSuffix(d, "."+other) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, d)
		}
	}
	return out
}

// dedupeCIDRsByContainment drops a prefix already covered by a wider prefix in
// the list. Unparseable values are kept: the policy validator reports them.
func dedupeCIDRsByContainment(cidrs []string) []string {
	parsed := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			// An IPv4-mapped IPv6 prefix is the same host space as IPv4: judge
			// containment in the unmapped form (the original string is kept).
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			parsed[i] = p.Masked()
		}
	}
	out := make([]string, 0, len(cidrs))
	for i, c := range cidrs {
		covered := false
		if parsed[i].IsValid() {
			for j := range cidrs {
				if i == j || !parsed[j].IsValid() {
					continue
				}
				if parsed[j] == parsed[i] {
					if j < i { // same network spelled differently: keep the first
						covered = true
						break
					}
					continue
				}
				if parsed[j].Bits() < parsed[i].Bits() && parsed[j].Contains(parsed[i].Addr()) {
					covered = true
					break
				}
			}
		}
		if !covered {
			out = append(out, c)
		}
	}
	return out
}

// emptyEgressScopeWarning describes the chat-spawn scope trap (#830): the task
// carries task_scope rows, but none of them widen the sandbox egress
// allowlist (agent-stamped rows are coverage-only until an operator approves
// them), so the per-task proxy starts empty and denies every connection. ""
// when there is nothing to warn about.
func emptyEgressScopeWarning(pg *db.DB, tid int64, info agent.SandboxRunInfo) string {
	if pg == nil || tid <= 0 || len(info.ScopeDomains) > 0 || len(info.ScopeCIDRs) > 0 {
		return ""
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, tid).Scan(&n); err != nil || n == 0 {
		return ""
	}
	return fmt.Sprintf("sandbox egress empty: this task has %d scope row(s), but none currently grant egress, so every connection from the sandbox will be denied. Agent-added scope is coverage-only until an operator approves it; once the scope is approved, the egress proxy is recreated with the new allowlist without restarting the task.", n)
}
