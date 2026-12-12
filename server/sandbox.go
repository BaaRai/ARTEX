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
	log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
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

// sandboxEgressGatewayHost is the name the per-task egress proxy container gets
// for the Docker host gateway. The runner adds it as an extra host mapping
// (host-gateway) so a proxy the operator configured on a host loopback address
// (a Tor SOCKS5 listener on 127.0.0.1:9050) is reachable from inside the task.
const sandboxEgressGatewayHost = "artex-host-gateway"

// sandboxEgressProxyFor returns the global egress proxy as the sandbox should
// use it, or "" when the sandbox should dial targets directly.
//
// With traffic capture on, the capture proxy is the agent's egress and already
// forwards through the global proxy (SetUpstreamProxy), so the sandbox must not
// stack a second hop; it stays direct inside its own allowlisted proxy. With
// capture off, the global proxy would otherwise never apply to Bash/tools in the
// worker, which is exactly the gap this closes.
func sandboxEgressProxyFor(m *Manager) string {
	if m == nil || m.TrafficEnabled() {
		return ""
	}
	return sandbox.EgressProxyForSandbox(m.GlobalProxy(), sandboxEgressGatewayHost)
}

// withGlobalEgressProxy adds the global egress proxy (mapped for the sandbox) to a
// run info, so the task's Bash and tools leave through it.
func withGlobalEgressProxy(m *Manager, info agent.SandboxRunInfo) agent.SandboxRunInfo {
	info.EgressProxy = sandboxEgressProxyFor(m)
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
	var errs []error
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
	// Autonomous mode: the operator took themselves out of the approval loop, so
	// the sandbox must not keep enforcing a narrow allowlist that was only ever
	// a reflection of approved scope. Widen egress to everything the request can
	// name, otherwise an auto-approved target is immediately 403'd by the proxy
	// and the engagement stalls in a different, more confusing way.
	//
	// The private/metadata denylist still applies: isDefaultDeniedAddr and the
	// k8s Never list are checked before the allowlist in the dial path, so
	// widening cannot reach loopback, link-local, or cloud metadata endpoints.
	// That is the one boundary autonomous mode must not cross.
	if pg.AutonomousModeEnabled() {
		// "*" is a sentinel meaning "any host", never a real domain or range.
		// It is resolved to AllowAll flags in NewEgressPolicy, not treated as a
		// suffix or prefix, so it cannot accidentally match a literal host.
		info.ScopeDomains = append(info.ScopeDomains, sandbox.ScopeSentinel)
		info.ScopeCIDRs = append(info.ScopeCIDRs, sandbox.ScopeSentinel)
	}
	// Advisory baseline is NOT merged here: ScopeDomains must stay a faithful
	// record of operator-approved target scope, which the drift tests, the #830
	// empty-scope warning and the audit trail all depend on. It is enforced as a
	// separate widening at the points that build an egress policy (see
	// SandboxRunInfo.EgressDomains).
	info.BaselineDomains = sandbox.BaselineDomainsEnv()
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
