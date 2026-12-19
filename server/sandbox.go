package server

import (
	"context"
	"errors"
	"fmt"
	"log"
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
	return wireRunInfoRefresh(info, pg, dataDir, taskID)
}

// wireRunInfoRefresh attaches the per-exec refresh hooks every attach site
// must carry: scope (with errors, so a read failure surfaces as
// NETWORK_POLICY_UNAVAILABLE instead of empty grants), block rules,
// target-gate declarations, and the operator egress upstream (unknown
// transport fails closed, never degrades to direct). Sites that build run
// info from the checked reader share this helper, so attaching can never
// downgrade what CurrentSandboxRunInfo refreshes.
func wireRunInfoRefresh(info agent.SandboxRunInfo, pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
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
	// The egress upstream follows the same per-exec refresh as scope and
	// block rules, so the documented "applies on the task's next exec" is
	// true even inside a long-running run. Concurrent runs of one task are
	// last-ensure-wins by arrival order: a stale stamp can briefly survive
	// until the next exec; both values are operator-sanctioned and no
	// policy decision moves with the transport.
	info.ResolveUpstream = func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if pg == nil {
			return "", errors.New("no database")
		}
		return readGlobalProxy(pg)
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
	return info
}

// errGlobalProxyRead marks a failed read of the operator's global_proxy
// setting. Unlike a scope read, an unknown transport cannot be degraded to
// a direct dial without silently bypassing the corporate proxy, so callers
// that gate execution fail closed on this sentinel.
var errGlobalProxyRead = errors.New("global_proxy: read failed")

// errScopeRead marks a failure that makes the returned grants (scope or
// block rules) untrustworthy. The operator global_proxy read is deliberately
// NOT one: an unknown transport fails closed on its own sentinel at exec
// time, while the grants beside it are complete and callers persisting
// scope (the egress-guard export) must not abort on an unrelated settings
// read failure and leave stale grants in the overlay.
var errScopeRead = errors.New("sandbox scope read")

// scopeUnreliable reports whether a checked read failed in a way that makes
// the returned grants untrustworthy: anything other than the transport read.
func scopeUnreliable(err error) bool {
	return err != nil && errors.Is(err, errScopeRead)
}

// settingGetter is the slice of *db.DB that readGlobalProxy needs, kept
// small so the fail-closed path is unit-testable without PostgreSQL.
type settingGetter interface {
	GetSetting(key string) (string, bool, error)
}

// readGlobalProxy loads the operator's global egress proxy URL. Empty with
// nil error means "no proxy configured" (direct dial, the historical
// behavior); an error means the transport is UNKNOWN and must not be
// treated as "no proxy".
func readGlobalProxy(g settingGetter) (string, error) {
	v, ok, err := g.GetSetting(settingGlobalProxy)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errGlobalProxyRead, err)
	}
	if !ok {
		return "", nil
	}
	s := strings.TrimSpace(v)
	if s == "" {
		return "", nil
	}
	// Normalize on read: a legacy row stored before canonicalization-on-write
	// (e.g. an uppercase scheme, which the K8s admission regex rejects
	// case-sensitively) would otherwise ride verbatim into the pod env. The
	// normalizer is idempotent; a value it no longer accepts keeps the stored
	// shape (today's behavior) instead of refusing every exec.
	if norm, nerr := db.NormalizeProxyAddress(s); nerr == nil {
		return norm, nil
	}
	return s, nil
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
		return info, fmt.Errorf("%w: no database", errScopeRead)
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info, fmt.Errorf("%w: invalid task id %q", errScopeRead, taskID)
	}
	var scopeErrs, transportErrs []error
	// Operator's global egress proxy (Settings -> global_proxy). Stamped per
	// exec so a Settings change takes effect on the task's next exec; the
	// runner compares it with the task's egress container fingerprint and
	// recreates the proxy when it changed, exactly like a scope change.
	// Empty (no row or cleared) = direct dial, the historical behavior. A
	// READ failure is not the same as "cleared": the transport is unknown
	// and dialing direct would silently bypass the corporate proxy, so the
	// error is collected (fail closed) instead of swallowed.
	if up, err := readGlobalProxy(pg); err != nil {
		transportErrs = append(transportErrs, err)
	} else {
		info.EgressUpstream = up
	}
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" && !seenDom[d] {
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
	seenDeny := map[string]bool{}
	ignoredDenyKinds := 0
	addDeny := func(r db.AssetInterceptRule) {
		if !r.Enabled {
			return
		}
		// Apply the same validation as the write path to older stored rules.
		req := assetInterceptRuleReq{Kind: r.Kind, Pattern: r.Pattern}
		if err := validateAssetInterceptRuleReq(&req); err != nil {
			scopeErrs = append(scopeErrs, fmt.Errorf("deny rule %d: %w", r.ID, err))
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
				scopeErrs = append(scopeErrs, fmt.Errorf("task_scope: %w", err))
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
			scopeErrs = append(scopeErrs, fmt.Errorf("task_scope: %w", err))
		}
	} else {
		scopeErrs = append(scopeErrs, fmt.Errorf("task_scope: %w", err))
	}
	// Company grants are frozen at operator-approval time in task_scope_egress.
	// Reading live company_scope/assets here let the planner's add_company_scope
	// widen an approved task's egress without a new operator decision.
	for _, cid := range companyIDs {
		entries, err := pg.CompanyEgressForTask(tid, cid)
		if err != nil {
			scopeErrs = append(scopeErrs, fmt.Errorf("task_scope_egress: %w", err))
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
		scopeErrs = append(scopeErrs, fmt.Errorf("task_intercept_rules: %w", err))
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
		scopeErrs = append(scopeErrs, fmt.Errorf("asset_intercept_rules: %w", err))
	}
	if len(scopeErrs) != 0 {
		// The initial caller can use this value without consulting the error.
		// Never expose partial grants if reading or validating the policy failed.
		// A transport-only failure keeps the complete grants: the exec path
		// fails closed on the unknown transport by itself.
		info.ScopeDomains = nil
		info.ScopeCIDRs = nil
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
	var errs []error
	if len(scopeErrs) != 0 {
		errs = append(errs, fmt.Errorf("%w: %w", errScopeRead, errors.Join(scopeErrs...)))
	}
	if len(transportErrs) != 0 {
		errs = append(errs, errors.Join(transportErrs...))
	}
	return info, errors.Join(errs...)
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
