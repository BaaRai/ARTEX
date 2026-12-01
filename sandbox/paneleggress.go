package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Panel egress controller for ARTEX_SANDBOX=off on Kubernetes.
//
// With the sandbox off, agent commands run inside the panel pod. The Helm chart
// then gives the panel a static egress NetworkPolicy that allows only cluster DNS,
// the database and this controller. This controller (artex-runner with
// ARTEX_RUNNER_BACKEND=panel-egress) owns a second NetworkPolicy that adds the
// union of the approved scope of the panel's live tasks, as IP blocks. The panel
// pushes that union (PUT /v1/panel-egress) and never holds Kubernetes credentials;
// the controller only manages NetworkPolicies in its own namespace.
//
// NetworkPolicies are additive, so the scope policy can only widen what the static
// policy allows. If the controller stops, the last policy it wrote stays in place
// and nothing new is allowed (fail closed).

const (
	BackendPanelEgress = "panel-egress"

	// EnvPanelEgressURL, set on the panel, is the controller's base URL. It is only
	// used with ARTEX_SANDBOX=off; the request token is ARTEX_RUNNER_TOKEN.
	EnvPanelEgressURL = "ARTEX_PANEL_EGRESS_URL"

	ManagedByPanelEgress = "artex-panel-egress"
	AnnotationEgressTask = "artex.panel-egress/tasks"

	PanelEgressWaiting  = "waiting"  // no scope pushed since the controller started
	PanelEgressEnforced = "enforced" // the policy matches the last pushed scope
	PanelEgressError    = "error"    // the last policy write failed; the previous policy stays

	defaultPanelEgressRefresh   = time.Minute
	defaultPanelEgressRetention = time.Hour
	defaultPanelEgressMaxBlocks = 4000
	panelEgressMaxHosts         = 5000
	panelEgressMaxCIDRs         = 2000
	panelEgressResolveTimeout   = 5 * time.Second
	panelEgressResolveWorkers   = 16
)

// PanelEgressScope is what the panel pushes: the union of the approved scope of
// its live tasks plus the services the panel itself must reach.
type PanelEgressScope struct {
	// Domains are approved scope domains (the domain itself is resolved).
	Domains []string `json:"domains,omitempty"`
	// Hostnames are known hosts under an approved domain (discovered assets).
	Hostnames []string `json:"hostnames,omitempty"`
	// CIDRs are approved scope CIDRs and IPs, allowed as they are.
	CIDRs []string `json:"cidrs,omitempty"`
	// ServiceHosts are hosts the panel needs whatever the tasks (LLM endpoints).
	ServiceHosts []string `json:"service_hosts,omitempty"`
	// Tasks is the number of tasks the union was built from (informational).
	Tasks int `json:"tasks"`
}

// PanelEgressStatus reports the controller's enforcement state.
type PanelEgressStatus struct {
	State         string    `json:"state"`
	Policy        string    `json:"policy"`
	Tasks         int       `json:"tasks"`
	Hosts         int       `json:"hosts"`
	IPBlocks      int       `json:"ip_blocks"`
	DeniedIPs     int       `json:"denied_ips,omitempty"`
	Rejected      int       `json:"rejected,omitempty"`
	Truncated     bool      `json:"truncated,omitempty"`
	ResolveErrors []string  `json:"resolve_errors,omitempty"`
	ScopeAt       time.Time `json:"scope_at,omitzero"`
	AppliedAt     time.Time `json:"applied_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
}

// PanelEgressBackend is implemented by the panel-egress controller; RunnerServer
// serves /v1/panel-egress only for a backend that implements it.
type PanelEgressBackend interface {
	ApplyPanelEgress(ctx context.Context, scope PanelEgressScope) (PanelEgressStatus, error)
	PanelEgressStatus() PanelEgressStatus
}

// PanelEgressConfig configures the controller.
type PanelEgressConfig struct {
	// Kube carries the API connection settings only (APIServer, TokenPath, CAPath,
	// Namespace).
	Kube KubeConfig
	// PolicyName is the NetworkPolicy the controller owns.
	PolicyName string
	// PanelSelector selects the panel pod.
	PanelSelector map[string]string
	// PolicyLabels are added to the policy's labels (e.g. the Helm instance).
	PolicyLabels map[string]string
	// ExtraHosts and ExtraCIDRs are always allowed (webhooks, MCP servers, ...).
	ExtraHosts []string
	ExtraCIDRs []string
	// DeniedCIDRs: resolved addresses inside these ranges are never allowed unless
	// an allowed CIDR covers them (same semantics as the per-task egress proxy).
	// Default DefaultProxyDeniedCIDRs.
	DeniedCIDRs []string
	// Refresh is how often hosts are re-resolved; Retention is how long an address
	// stays allowed after a host last resolved to it (DNS rotation).
	Refresh   time.Duration
	Retention time.Duration
	// MaxIPBlocks caps the policy size.
	MaxIPBlocks int

	// Resolver and Now are replaced in tests.
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Now      func() time.Time
}

// PanelEgressController maintains the panel's scope NetworkPolicy.
type PanelEgressController struct {
	cfg        PanelEgressConfig
	kube       *KubernetesBackend
	denied     []netip.Prefix
	extraCIDRs []netip.Prefix
	extraHosts []string

	// applyMu serialises policy writes.
	applyMu sync.Mutex

	mu    sync.Mutex
	scope *PanelEgressScope
	// seen: host -> address -> last time the host resolved to it.
	seen          map[string]map[netip.Addr]time.Time
	resolveErrors map[string]string
	rejected      int
	lastHash      string
	lastApply     time.Time
	status        PanelEgressStatus
}

var policyNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

var hostnameRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// normalizeEgressHost lowercases host, strips a wildcard prefix and a trailing
// dot, and returns "" for anything that is not a DNS name (IP literals included:
// like the per-task proxy, an IP is allowed only through a scope CIDR).
func normalizeEgressHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimPrefix(h, ".")
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	if !hostnameRE.MatchString(h) {
		return ""
	}
	return h
}

// parseEgressCIDR accepts a CIDR or a bare IP and returns the masked prefix.
func parseEgressCIDR(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// NewPanelEgressController validates cfg and connects to the Kubernetes API.
func NewPanelEgressController(cfg PanelEgressConfig) (*PanelEgressController, error) {
	if cfg.PolicyName == "" || !policyNameRE.MatchString(cfg.PolicyName) {
		return nil, fmt.Errorf("panel egress: invalid policy name %q", cfg.PolicyName)
	}
	if len(cfg.PanelSelector) == 0 {
		return nil, errors.New("panel egress: a panel pod selector is required")
	}
	if cfg.DeniedCIDRs == nil {
		cfg.DeniedCIDRs = DefaultProxyDeniedCIDRs
	}
	if cfg.Refresh <= 0 {
		cfg.Refresh = defaultPanelEgressRefresh
	}
	if cfg.Retention <= 0 {
		cfg.Retention = defaultPanelEgressRetention
	}
	if cfg.Retention < cfg.Refresh {
		return nil, fmt.Errorf("panel egress: retention %s is shorter than the refresh interval %s", cfg.Retention, cfg.Refresh)
	}
	if cfg.MaxIPBlocks <= 0 {
		cfg.MaxIPBlocks = defaultPanelEgressMaxBlocks
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Resolver == nil {
		cfg.Resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	c := &PanelEgressController{
		cfg:           cfg,
		seen:          map[string]map[netip.Addr]time.Time{},
		resolveErrors: map[string]string{},
		status:        PanelEgressStatus{State: PanelEgressWaiting, Policy: cfg.PolicyName},
	}
	for _, d := range cfg.DeniedCIDRs {
		p, ok := parseEgressCIDR(d)
		if !ok {
			return nil, fmt.Errorf("panel egress: invalid denied CIDR %q", d)
		}
		c.denied = append(c.denied, p)
	}
	for _, e := range cfg.ExtraCIDRs {
		p, ok := parseEgressCIDR(e)
		if !ok {
			return nil, fmt.Errorf("panel egress: invalid extra CIDR %q", e)
		}
		c.extraCIDRs = append(c.extraCIDRs, p)
	}
	for _, h := range cfg.ExtraHosts {
		n := normalizeEgressHost(h)
		if n == "" {
			return nil, fmt.Errorf("panel egress: invalid extra host %q (IP addresses go in the extra CIDRs)", h)
		}
		c.extraHosts = append(c.extraHosts, n)
	}
	kube, err := newKubeConn(cfg.Kube)
	if err != nil {
		return nil, err
	}
	c.kube = kube
	return c, nil
}

// PanelEgressConfigFromEnv reads the controller settings:
//
//	ARTEX_KUBE_NAMESPACE               namespace of the panel (default: own)
//	ARTEX_PANEL_EGRESS_POLICY          NetworkPolicy name (required)
//	ARTEX_PANEL_EGRESS_SELECTOR        comma list of k=v selecting the panel pod (required)
//	ARTEX_PANEL_EGRESS_LABELS          comma list of k=v added to the policy
//	ARTEX_PANEL_EGRESS_EXTRA_HOSTS     comma list of always-allowed hosts
//	ARTEX_PANEL_EGRESS_EXTRA_CIDRS     comma list of always-allowed CIDRs
//	ARTEX_PANEL_EGRESS_DENIED_CIDRS    comma list; default DefaultProxyDeniedCIDRs
//	ARTEX_PANEL_EGRESS_REFRESH         Go duration; default 1m
//	ARTEX_PANEL_EGRESS_RETENTION       Go duration; default 1h
//	ARTEX_PANEL_EGRESS_MAX_IP_BLOCKS   default 4000
func PanelEgressConfigFromEnv() (PanelEgressConfig, error) {
	get := func(k string) string { return strings.TrimSpace(os.Getenv(k)) }
	cfg := PanelEgressConfig{
		Kube:       KubeConfig{Namespace: get("ARTEX_KUBE_NAMESPACE")},
		PolicyName: get("ARTEX_PANEL_EGRESS_POLICY"),
		ExtraHosts: ParseCSV(get("ARTEX_PANEL_EGRESS_EXTRA_HOSTS")),
		ExtraCIDRs: ParseCSV(get("ARTEX_PANEL_EGRESS_EXTRA_CIDRS")),
	}
	labels := func(env string) (map[string]string, error) {
		out := map[string]string{}
		for _, kv := range ParseCSV(get(env)) {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return nil, fmt.Errorf("%s: %q is not key=value", env, kv)
			}
			out[k] = v
		}
		return out, nil
	}
	var err error
	if cfg.PanelSelector, err = labels("ARTEX_PANEL_EGRESS_SELECTOR"); err != nil {
		return cfg, err
	}
	if cfg.PolicyLabels, err = labels("ARTEX_PANEL_EGRESS_LABELS"); err != nil {
		return cfg, err
	}
	if v := get("ARTEX_PANEL_EGRESS_DENIED_CIDRS"); v != "" {
		cfg.DeniedCIDRs = ParseCSV(v)
	}
	for env, dst := range map[string]*time.Duration{"ARTEX_PANEL_EGRESS_REFRESH": &cfg.Refresh, "ARTEX_PANEL_EGRESS_RETENTION": &cfg.Retention} {
		if v := get(env); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return cfg, fmt.Errorf("%s: %q is not a positive duration", env, v)
			}
			*dst = d
		}
	}
	if v := get("ARTEX_PANEL_EGRESS_MAX_IP_BLOCKS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("ARTEX_PANEL_EGRESS_MAX_IP_BLOCKS: %q is not a positive integer", v)
		}
		cfg.MaxIPBlocks = n
	}
	return cfg, nil
}

// getPolicy reads the scope policy; found is false when it does not exist. The
// chart's Role allows get/update on this one name only.
func (c *PanelEgressController) getPolicy(ctx context.Context) (found bool, err error) {
	err = c.kube.do(ctx, http.MethodGet, c.kube.nsPath("networkpolicies")+"/"+url.PathEscape(c.cfg.PolicyName), nil, nil)
	if isKubeStatus(err, http.StatusNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Ping checks that the API is reachable and the controller may read its policy.
func (c *PanelEgressController) Ping(ctx context.Context) error {
	_, err := c.getPolicy(ctx)
	if err != nil && !errors.Is(err, ErrDockerUnavailable) {
		return fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	return err
}

// Recover leaves an existing policy untouched: until the panel pushes its scope,
// the policy written before a restart keeps applying. It reports 1 when one exists.
func (c *PanelEgressController) Recover(ctx context.Context) (int, error) {
	found, err := c.getPolicy(ctx)
	if found {
		return 1, nil
	}
	return 0, err
}

// WorkerCount is always 0: the controller runs no task pods.
func (c *PanelEgressController) WorkerCount() int { return 0 }

var errPanelEgressNoExec = fmt.Errorf("%w: this runner only manages the panel egress policy (ARTEX_RUNNER_BACKEND=%s)", ErrBadRequest, BackendPanelEgress)

func (c *PanelEgressController) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, errPanelEgressNoExec
}
func (c *PanelEgressController) Kill(context.Context, string) error   { return errPanelEgressNoExec }
func (c *PanelEgressController) Delete(context.Context, string) error { return errPanelEgressNoExec }

// PanelEgressStatus returns a copy of the current status.
func (c *PanelEgressController) PanelEgressStatus() PanelEgressStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	st.ResolveErrors = slices.Clone(st.ResolveErrors)
	return st
}

// wantedHosts returns every host the current scope needs resolved.
func (c *PanelEgressController) wantedHosts() map[string]bool {
	want := map[string]bool{}
	for _, h := range c.extraHosts {
		want[h] = true
	}
	if c.scope != nil {
		for _, list := range [][]string{c.scope.Domains, c.scope.Hostnames, c.scope.ServiceHosts} {
			for _, h := range list {
				want[h] = true
			}
		}
	}
	return want
}

// ApplyPanelEgress replaces the scope, drops addresses of hosts that left it,
// resolves hosts that are new, and writes the policy.
func (c *PanelEgressController) ApplyPanelEgress(ctx context.Context, in PanelEgressScope) (PanelEgressStatus, error) {
	if len(in.Domains)+len(in.Hostnames)+len(in.ServiceHosts) > panelEgressMaxHosts {
		return c.PanelEgressStatus(), fmt.Errorf("%w: more than %d hosts", ErrBadRequest, panelEgressMaxHosts)
	}
	if len(in.CIDRs) > panelEgressMaxCIDRs {
		return c.PanelEgressStatus(), fmt.Errorf("%w: more than %d CIDRs", ErrBadRequest, panelEgressMaxCIDRs)
	}
	rejected := 0
	norm := func(list []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, h := range list {
			n := normalizeEgressHost(h)
			if n == "" {
				rejected++
				continue
			}
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out
	}
	scope := PanelEgressScope{
		Domains:      norm(in.Domains),
		Hostnames:    norm(in.Hostnames),
		ServiceHosts: norm(in.ServiceHosts),
		Tasks:        in.Tasks,
	}
	cidrSeen := map[string]bool{}
	for _, raw := range in.CIDRs {
		p, ok := parseEgressCIDR(raw)
		if !ok {
			rejected++
			continue
		}
		if s := p.String(); !cidrSeen[s] {
			cidrSeen[s] = true
			scope.CIDRs = append(scope.CIDRs, s)
		}
	}
	sort.Strings(scope.CIDRs)

	c.mu.Lock()
	c.scope = &scope
	c.rejected = rejected
	c.status.ScopeAt = c.cfg.Now()
	want := c.wantedHosts()
	for h := range c.seen {
		if !want[h] {
			delete(c.seen, h) // revoked: its addresses go now, not after the retention window
		}
	}
	for h := range c.resolveErrors {
		if !want[h] {
			delete(c.resolveErrors, h)
		}
	}
	var fresh []string
	for h := range want {
		if _, ok := c.seen[h]; !ok {
			fresh = append(fresh, h)
		}
	}
	c.mu.Unlock()

	c.resolve(ctx, fresh)
	err := c.reconcile(ctx, false)
	return c.PanelEgressStatus(), err
}

// Refresh re-resolves every wanted host, expires stale addresses and writes the
// policy if it changed. Run calls it every cfg.Refresh.
func (c *PanelEgressController) Refresh(ctx context.Context) error {
	c.mu.Lock()
	if c.scope == nil {
		c.mu.Unlock()
		return nil // nothing pushed yet: keep whatever policy exists
	}
	var hosts []string
	for h := range c.wantedHosts() {
		hosts = append(hosts, h)
	}
	c.mu.Unlock()
	c.resolve(ctx, hosts)
	return c.reconcile(ctx, false)
}

// Run refreshes periodically until ctx ends.
func (c *PanelEgressController) Run(ctx context.Context) {
	t := time.NewTicker(c.cfg.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.Refresh(ctx); err != nil {
				log.Printf("[panel-egress] refresh: %v", err)
			}
		}
	}
}

// resolve looks hosts up concurrently and records the answers. A failed lookup
// keeps the host's previous addresses until they expire.
func (c *PanelEgressController) resolve(ctx context.Context, hosts []string) {
	if len(hosts) == 0 {
		return
	}
	type result struct {
		host  string
		addrs []netip.Addr
		err   error
	}
	jobs := make(chan string)
	results := make(chan result)
	workers := min(panelEgressResolveWorkers, len(hosts))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				rctx, cancel := context.WithTimeout(ctx, panelEgressResolveTimeout)
				addrs, err := c.cfg.Resolver(rctx, h)
				cancel()
				results <- result{h, addrs, err}
			}
		}()
	}
	go func() {
		for _, h := range hosts {
			jobs <- h
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	var got []result
	for r := range results {
		got = append(got, r)
	}
	now := c.cfg.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	want := c.wantedHosts()
	for _, r := range got {
		if !want[r.host] {
			continue // revoked while resolving
		}
		if _, ok := c.seen[r.host]; !ok {
			c.seen[r.host] = map[netip.Addr]time.Time{}
		}
		if r.err != nil || len(r.addrs) == 0 {
			msg := "no addresses"
			if r.err != nil {
				msg = r.err.Error()
			}
			c.resolveErrors[r.host] = msg
			continue
		}
		delete(c.resolveErrors, r.host)
		for _, a := range r.addrs {
			c.seen[r.host][a.Unmap()] = now
		}
	}
}

func (c *PanelEgressController) isDenied(a netip.Addr) bool {
	if a.Is6() {
		return true // like the per-task proxy: IPv6 only through a scope CIDR
	}
	for _, p := range c.denied {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// buildPolicy computes the NetworkPolicy for the current state. Callers hold c.mu.
func (c *PanelEgressController) buildPolicy() (obj map[string]any, st PanelEgressStatus) {
	now := c.cfg.Now()
	allowed := slices.Clone(c.extraCIDRs)
	if c.scope != nil {
		for _, s := range c.scope.CIDRs {
			if p, ok := parseEgressCIDR(s); ok {
				allowed = append(allowed, p)
			}
		}
	}
	covered := func(a netip.Addr) bool {
		for _, p := range allowed {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	seenPrefix := map[netip.Prefix]bool{}
	var cidrs []netip.Prefix
	for _, p := range allowed {
		if !seenPrefix[p] {
			seenPrefix[p] = true
			cidrs = append(cidrs, p)
		}
	}
	var addrs []netip.Prefix
	for _, m := range c.seen {
		for a, at := range m {
			if now.Sub(at) > c.cfg.Retention {
				delete(m, a) // expired: the host has not resolved to it for a whole window
				continue
			}
			switch {
			case covered(a):
			case c.isDenied(a):
				st.DeniedIPs++
			default:
				p := netip.PrefixFrom(a, a.BitLen())
				if !seenPrefix[p] {
					seenPrefix[p] = true
					addrs = append(addrs, p)
				}
			}
		}
	}
	cmp := func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	}
	slices.SortFunc(cidrs, cmp)
	slices.SortFunc(addrs, cmp)
	// Explicit CIDRs first: when the cap is hit, resolved addresses are dropped.
	all := append(cidrs, addrs...)
	if len(all) > c.cfg.MaxIPBlocks {
		all = all[:c.cfg.MaxIPBlocks]
		st.Truncated = true
	}
	blocks := make([]any, 0, len(all))
	for _, p := range all {
		blocks = append(blocks, map[string]any{"ipBlock": map[string]any{"cidr": p.String()}})
	}
	// An egress rule with no "to" allows everything: emit a rule only with peers.
	egress := []any{}
	if len(blocks) > 0 {
		egress = append(egress, map[string]any{"to": blocks})
	}
	labels := map[string]string{}
	for k, v := range c.cfg.PolicyLabels {
		labels[k] = v
	}
	labels[LabelManagedBy] = ManagedByPanelEgress
	tasks := 0
	if c.scope != nil {
		tasks = c.scope.Tasks
	}
	obj = map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":        c.cfg.PolicyName,
			"labels":      labels,
			"annotations": map[string]string{AnnotationEgressTask: strconv.Itoa(tasks)},
		},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": c.cfg.PanelSelector},
			"policyTypes": []string{"Egress"},
			"egress":      egress,
		},
	}
	st.Tasks = tasks
	st.Hosts = len(c.seen)
	st.IPBlocks = len(all)
	return obj, st
}

// reconcile writes the policy when it differs from the last one written, or when
// the last write is older than five refresh intervals (re-creates a deleted policy).
func (c *PanelEgressController) reconcile(ctx context.Context, force bool) error {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()

	c.mu.Lock()
	obj, st := c.buildPolicy()
	raw, _ := json.Marshal(obj)
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	now := c.cfg.Now()
	stale := now.Sub(c.lastApply) > 5*c.cfg.Refresh
	same := hash == c.lastHash && c.status.State == PanelEgressEnforced
	c.mu.Unlock()

	var err error
	if force || !same || stale {
		err = c.kube.applyPolicy(ctx, obj)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.status
	st.Policy = c.cfg.PolicyName
	st.Rejected = c.rejected
	st.ScopeAt = prev.ScopeAt
	for h, e := range c.resolveErrors {
		if len(st.ResolveErrors) >= 10 {
			break
		}
		st.ResolveErrors = append(st.ResolveErrors, h+": "+e)
	}
	sort.Strings(st.ResolveErrors)
	if err != nil {
		st.State = PanelEgressError
		st.LastError = err.Error()
		st.AppliedAt = prev.AppliedAt
		c.status = st
		log.Printf("[panel-egress] write %s failed, previous policy stays: %v", c.cfg.PolicyName, err)
		return err
	}
	st.State = PanelEgressEnforced
	st.AppliedAt = prev.AppliedAt
	if force || !same || stale {
		st.AppliedAt = now
		c.lastApply = now
		if hash != c.lastHash {
			log.Printf("[panel-egress] policy %s enforced: %d task(s), %d host(s), %d IP block(s), %d denied address(es)%s",
				c.cfg.PolicyName, st.Tasks, st.Hosts, st.IPBlocks, st.DeniedIPs, map[bool]string{true: ", TRUNCATED", false: ""}[st.Truncated])
		}
		c.lastHash = hash
	}
	c.status = st
	return nil
}
