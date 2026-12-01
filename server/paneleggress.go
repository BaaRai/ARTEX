package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Scope-restricted panel egress for ARTEX_SANDBOX=off on Kubernetes.
//
// With the sandbox off, agent commands run inside the panel pod. The Helm chart
// then restricts the panel's egress to DNS, the database and the panel egress
// controller (an artex-runner with ARTEX_RUNNER_BACKEND=panel-egress), which
// adds the approved scope of the live tasks as a NetworkPolicy. The panel computes
// that scope from PostgreSQL with the same taskSandboxRunInfo the per-task egress
// proxy uses, and pushes it: on each planner/worker turn (so a task's scope is in
// place before its commands run) and every panelEgressInterval (so a revoked scope
// or a finished task drops out, and a restarted controller gets the scope back).
// The panel holds no Kubernetes credentials. Nothing here runs without
// ARTEX_PANEL_EGRESS_URL, which only the chart sets, and only in off mode.

// PanelEgressClient is the subset of *sandbox.Client the panel uses.
type PanelEgressClient interface {
	ApplyPanelEgress(ctx context.Context, scope sandbox.PanelEgressScope) (sandbox.PanelEgressStatus, error)
}

const (
	panelEgressInterval    = 30 * time.Second
	panelEgressPushTimeout = 10 * time.Second
	// panelEgressRetryAfter: after a failed push, turns do not retry for this long
	// (the periodic sync still does), so a dead controller does not slow every turn.
	panelEgressRetryAfter = 15 * time.Second
	// panelEgressMaxKnownHosts caps the discovered hostnames pushed per sync.
	panelEgressMaxKnownHosts = 2000
)

// PanelEgressState is what GET /api/health reports as "sandbox_egress".
type PanelEgressState struct {
	// State: "pending" (no successful push yet), "enforced", or "error" (the last
	// push failed; the previous policy, if any, stays in place).
	State     string    `json:"state"`
	Policy    string    `json:"policy,omitempty"`
	Tasks     int       `json:"tasks"`
	Hosts     int       `json:"hosts"`
	IPBlocks  int       `json:"ip_blocks"`
	Truncated bool      `json:"truncated,omitempty"`
	LastSync  time.Time `json:"last_sync,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

type panelEgress struct {
	client       PanelEgressClient
	pg           *db.DB
	dataDir      string
	serviceHosts []string
	interval     time.Duration
	now          func() time.Time

	syncMu   sync.Mutex // one push at a time
	lastHash string
	lastPush time.Time
	lastFail time.Time

	mu    sync.Mutex
	state PanelEgressState
}

// WithPanelEgress enables scope-restricted panel egress (ARTEX_SANDBOX=off on
// Kubernetes). serviceHosts are hosts the panel always needs (LLM endpoints from
// the environment, see PanelEgressEnvHosts).
func WithPanelEgress(client PanelEgressClient, serviceHosts []string) Option {
	return func(s *Server) {
		if client == nil {
			return
		}
		s.panelEgress = &panelEgress{
			client:       client,
			serviceHosts: serviceHosts,
			interval:     panelEgressInterval,
			now:          time.Now,
			state:        PanelEgressState{State: "pending"},
		}
	}
}

// startPanelEgress wires the panel egress sync into the engine and starts it.
// Only ARTEX_SANDBOX=off uses it: required mode has its per-task proxies.
func (s *Server) startPanelEgress(ctx context.Context, dataDir string) {
	if s.panelEgress == nil {
		return
	}
	if s.sandboxMode != sandbox.ModeOff {
		log.Printf("[sandbox] %s is set but ARTEX_SANDBOX=%s: panel egress control applies only to ARTEX_SANDBOX=off, ignored", sandbox.EnvPanelEgressURL, s.sandboxMode)
		s.panelEgress = nil
		return
	}
	if s.m != nil {
		s.panelEgress.pg = s.m.pg
	}
	s.panelEgress.dataDir = dataDir
	s.engine.panelEgress = s.panelEgress
	go s.panelEgress.run(ctx)
}

// PanelEgressEnvHosts returns the LLM endpoint hosts implied by the startup
// environment. Call it before New: New scrubs these variables.
func PanelEgressEnvHosts() []string {
	var out []string
	if os.Getenv("ANTHROPIC_API_KEY") != "" {
		out = append(out, "api.anthropic.com")
	}
	if os.Getenv("OPENAI_API_KEY") != "" {
		out = append(out, "api.openai.com")
	}
	for _, k := range []string{"ARTEX_LLM_BASE_URL", "ARTEX_LLM_PROXY"} {
		if h := urlHost(os.Getenv(k)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// urlHost returns the DNS host of a URL, or "" for an empty, unparsable or IP
// literal URL (an IP endpoint belongs in sandbox.offModeEgress.extraCIDRs).
func urlHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(h); err == nil || h == "" {
		return ""
	}
	return h
}

// llmProfileHosts returns the endpoint and proxy hosts of every saved LLM profile.
func llmProfileHosts(pg *db.DB) []string {
	if pg == nil {
		return nil
	}
	rows, err := pg.Query(`SELECT format, COALESCE(base_url,''), COALESCE(proxy,'') FROM llm_profiles`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var format, base, proxy string
		if rows.Scan(&format, &base, &proxy) != nil {
			continue
		}
		if base == "" {
			switch format {
			case "anthropic":
				base = "https://api.anthropic.com"
			case "openai", "openai-responses":
				base = "https://api.openai.com"
			}
		}
		for _, u := range []string{base, proxy} {
			if h := urlHost(u); h != "" {
				out = append(out, h)
			}
		}
	}
	return out
}

// liveTaskIDs returns the tasks whose agents may still run commands.
func liveTaskIDs(pg *db.DB) ([]int64, error) {
	if pg == nil {
		return nil, nil
	}
	rows, err := pg.Query(`SELECT id FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL AND status IN ('created','running','paused') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// knownHostsUnder returns discovered asset hostnames equal to or under one of
// domains (at most limit). An approved domain covers its subdomains, as in the
// per-task proxy; a NetworkPolicy needs addresses, so the hosts are listed.
func knownHostsUnder(pg *db.DB, domains []string, limit int) []string {
	if pg == nil || len(domains) == 0 {
		return nil
	}
	rows, err := pg.Query(`SELECT DISTINCT lower(a.domain) FROM assets a
		JOIN unnest($1::text[]) AS s(d) ON lower(a.domain) = s.d OR lower(a.domain) LIKE '%.' || s.d
		WHERE a.domain IS NOT NULL AND a.domain <> '' ORDER BY 1 LIMIT $2`, domains, limit*2)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) != nil {
			continue
		}
		// LIKE treats '_' as a wildcard: check the suffix exactly.
		for _, d := range domains {
			if h == d || strings.HasSuffix(h, "."+d) {
				out = append(out, h)
				break
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}

// buildPanelEgressScope computes the union of the approved scope of every live
// task, the known hosts under it, and the LLM endpoints.
func buildPanelEgressScope(pg *db.DB, dataDir string, serviceHosts []string) (sandbox.PanelEgressScope, error) {
	var scope sandbox.PanelEgressScope
	ids, err := liveTaskIDs(pg)
	if err != nil {
		return scope, err
	}
	doms, cidrs := map[string]bool{}, map[string]bool{}
	for _, id := range ids {
		info := taskSandboxRunInfo(pg, dataDir, strconv.FormatInt(id, 10))
		for _, d := range info.ScopeDomains {
			doms[d] = true
		}
		for _, c := range info.ScopeCIDRs {
			cidrs[c] = true
		}
	}
	scope.Tasks = len(ids)
	for d := range doms {
		scope.Domains = append(scope.Domains, d)
	}
	for c := range cidrs {
		scope.CIDRs = append(scope.CIDRs, c)
	}
	sort.Strings(scope.Domains)
	sort.Strings(scope.CIDRs)
	scope.Hostnames = knownHostsUnder(pg, scope.Domains, panelEgressMaxKnownHosts)
	svc := map[string]bool{}
	for _, h := range append(append([]string{}, serviceHosts...), llmProfileHosts(pg)...) {
		svc[h] = true
	}
	for h := range svc {
		scope.ServiceHosts = append(scope.ServiceHosts, h)
	}
	sort.Strings(scope.ServiceHosts)
	return scope, nil
}

func scopeHash(s sandbox.PanelEgressScope) string {
	raw, _ := json.Marshal(s)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// sync pushes the current scope when it changed since the last successful push,
// or when force is set.
func (p *panelEgress) sync(ctx context.Context, force bool) error {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	scope, err := buildPanelEgressScope(p.pg, p.dataDir, p.serviceHosts)
	if err != nil {
		p.setError("read scope: " + err.Error())
		return err
	}
	h := scopeHash(scope)
	if !force && (h == p.lastHash || p.now().Sub(p.lastFail) < panelEgressRetryAfter) {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, panelEgressPushTimeout)
	st, err := p.client.ApplyPanelEgress(pctx, scope)
	cancel()
	if err != nil {
		p.lastHash, p.lastFail = "", p.now() // a later turn retries
		p.setError(err.Error())
		return err
	}
	p.lastHash, p.lastPush = h, p.now()
	p.mu.Lock()
	prev := p.state.State
	p.state = PanelEgressState{
		State: st.State, Policy: st.Policy, Tasks: st.Tasks, Hosts: st.Hosts, IPBlocks: st.IPBlocks,
		Truncated: st.Truncated, LastSync: p.lastPush, LastError: st.LastError,
	}
	p.mu.Unlock()
	if prev != st.State {
		log.Printf("[sandbox] off-mode panel egress %s: policy %s, %d task(s), %d host(s), %d IP block(s)", st.State, st.Policy, st.Tasks, st.Hosts, st.IPBlocks)
	}
	return nil
}

func (p *panelEgress) setError(msg string) {
	p.mu.Lock()
	prev := p.state.State
	p.state.State = "error"
	p.state.LastError = msg
	p.mu.Unlock()
	if prev != "error" {
		log.Printf("[sandbox] off-mode panel egress: push failed, the previous policy stays and new scope is not reachable: %s", msg)
	}
}

// snapshot returns the state for /api/health.
func (p *panelEgress) snapshot() PanelEgressState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// ensure is called before every planner/worker turn of a task: a scope approved
// since the last push is in the policy before the turn's commands run.
func (p *panelEgress) ensure(ctx context.Context) {
	if p == nil {
		return
	}
	_ = p.sync(context.WithoutCancel(ctx), false)
}

// run pushes the scope at startup and every interval until ctx ends.
func (p *panelEgress) run(ctx context.Context) {
	_ = p.sync(ctx, true)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = p.sync(ctx, true)
		}
	}
}
