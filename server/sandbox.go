package server

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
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

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info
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
	// Only operator-approved rows grant egress: source 'manual' (operator) and
	// 'agent' (goal agent from the task text). 'auto' rows are the conservative
	// scope the worker's own inserted assets imply; granting egress from them
	// would let the worker widen its own egress. A failure anywhere below leaves
	// the scope unresolved: it is recorded in ScopeErr, the lists are cleared and
	// every sandbox exec / panel-side fetch of the task is refused (fail closed).
	fail := func(what string, err error) agent.SandboxRunInfo {
		err = fmt.Errorf("resolve egress scope for task %s: %s: %w", taskID, what, err)
		log.Printf("[sandbox] %v; egress denied until it resolves", err)
		info.ScopeDomains, info.ScopeCIDRs = nil, nil
		info.ScopeErr = err
		return info
	}
	rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'') FROM task_scope WHERE task_id=$1 AND source IN ('agent','manual')`, tid)
	if err != nil {
		return fail("task_scope query", err)
	}
	for rows.Next() {
		var kind, dom, netStr, val string
		if err := rows.Scan(&kind, &dom, &netStr, &val); err != nil {
			_ = rows.Close()
			return fail("task_scope scan", err)
		}
		switch kind {
		// Company scope entries grant no egress here: the operator-approval record that
		// freezes a company's hosts (task_scope_egress upstream) is not part of this
		// port, and live company assets would let the planner widen egress by itself.
		case "root_domain", "subdomain":
			if dom != "" {
				addDom(dom)
			} else {
				addDom(val)
			}
		case "cidr", "ip":
			if netStr != "" {
				addCIDR(netStr)
			} else {
				addCIDR(val)
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fail("task_scope rows", err)
	}
	_ = rows.Close()
	rows, err = pg.Query(`SELECT kind, pattern FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow'`, tid)
	if err != nil {
		return fail("task_intercept_rules query", err)
	}
	for rows.Next() {
		var kind, pat string
		if err := rows.Scan(&kind, &pat); err != nil {
			_ = rows.Close()
			return fail("task_intercept_rules scan", err)
		}
		switch kind {
		case "exact_domain", "domain_suffix":
			addDom(pat)
		// The single-address kind is exact_ip; NewEgressPolicy reads a bare address as a host prefix.
		case "cidr", "ip", "exact_ip":
			addCIDR(pat)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fail("task_intercept_rules rows", err)
	}
	_ = rows.Close()
	return info
}
