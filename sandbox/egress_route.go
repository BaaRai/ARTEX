package sandbox

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

// The modes of an EgressRoute.
const (
	RouteDirect = "direct"
	RouteVPN    = "vpn"
)

// EnvEgressVPNDNS set to "1" makes an egress proxy resolve targets through the
// VPN (EgressPolicy.UseVPNResolver).
const EnvEgressVPNDNS = "ARTEX_EGRESS_VPN_DNS"

// EgressNeedsVPNDNS is to EnvEgressVPNDNS what EgressNeedsUpstream is to
// EnvEgressUpstreamProxy: an image that knows only the upstream proxy would send
// the traffic through the VPN and the lookups around it.
const EgressNeedsVPNDNS = "needs-vpn-dns"

// EgressRoute is how the connections of all tasks leave the runner.
type EgressRoute struct {
	Mode string `json:"mode"` // RouteDirect or RouteVPN
	// Instance is vpnapi.Status.Instance, for RouteVPN only. An egress proxy
	// keeps the address of the artex-vpn container it started with, so a new
	// container needs new proxies.
	Instance string `json:"instance,omitempty"`
}

// EgressRouter is an optional Backend extension for backends with egress routes.
type EgressRouter interface {
	// SetEgressRoute returns nil only when no egress proxy of another route runs.
	SetEgressRoute(ctx context.Context, r EgressRoute) error
}

var routeInstanceRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidateEgressRoute accepts the route "direct" without an instance and the route
// "vpn" with one.
func ValidateEgressRoute(r EgressRoute) error {
	switch {
	case r.Mode == RouteDirect && r.Instance == "":
	case r.Mode == RouteVPN && routeInstanceRE.MatchString(r.Instance):
	default:
		return fmt.Errorf(`%w: egress route must be "direct", or "vpn" with an instance of 1 to 64 characters of [A-Za-z0-9_-]`, ErrBadRequest)
	}
	return nil
}

// VPNSupported reports whether this runner can take the route "vpn". An
// operator's own upstream proxy excludes it.
func (b *DockerBackend) VPNSupported() bool {
	return b.cfg.VPNToken != "" && b.cfg.EgressUpstreamProxy == ""
}

func (b *DockerBackend) checkRouteSupported(r EgressRoute) error {
	if err := ValidateEgressRoute(r); err != nil {
		return err
	}
	if r.Mode == RouteVPN && !b.VPNSupported() {
		return fmt.Errorf("%w: this runner cannot send traffic through the VPN: %s is empty or %s is set", ErrBadRequest, vpnapi.EnvToken, EnvEgressUpstreamProxy)
	}
	return nil
}

// SetEgressRoute moves the runner to route r and removes every task egress proxy
// of another route before it returns. After an error the runner is on r, but no
// task request goes on until the old proxies are gone.
func (b *DockerBackend) SetEgressRoute(ctx context.Context, r EgressRoute) error {
	if err := b.checkRouteSupported(r); err != nil || b.cfg.VPNToken == "" {
		return err
	}
	unlock, err := b.lockRoute(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return b.applyRoute(ctx, r)
}

// admitRoute checks the route of a task request against the route of the runner.
//
// A request carries the route its sender was on when it wrote the request, which
// may have changed since, and the runner cannot tell. So a request never opens the
// direct route, not even on a runner that knows no route yet: only SetEgressRoute
// does. It can move the runner to the VPN, from the direct route or from none,
// which at worst blocks traffic. Between two VPN instances the runner cannot tell
// the older one, so that also takes SetEgressRoute.
func (b *DockerBackend) admitRoute(ctx context.Context, r *EgressRoute) error {
	if r != nil {
		if err := b.checkRouteSupported(*r); err != nil {
			return err
		}
	}
	if b.cfg.VPNToken == "" {
		return nil
	}
	if r == nil {
		return fmt.Errorf("%w: the request names no egress route, which this runner needs because %s is set", ErrBadRequest, vpnapi.EnvToken)
	}
	if current, applied := b.routeState(); applied && current == *r {
		return nil
	}
	unlock, err := b.lockRoute(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if current, _ := b.routeState(); current != *r && (r.Mode != RouteVPN || current.Mode == RouteVPN) {
		return fmt.Errorf("%w: the request is for route %q, the runner is on %q", ErrEgressRoute, r.Mode, cmp.Or(current.Mode, "unknown"))
	}
	return b.applyRoute(ctx, *r)
}

// taskRoute is the route to build an egress proxy with: that of the runner, never
// that of a request. The caller holds the task's cleanupMu, so applyRoute, which
// takes that lock after it has stored a new route, finds the proxy of the old one.
func (b *DockerBackend) taskRoute() (EgressRoute, error) {
	if b.cfg.VPNToken == "" {
		return EgressRoute{}, nil
	}
	r, _ := b.routeState()
	if r.Mode == "" {
		return r, fmt.Errorf("%w: the runner knows no egress route", ErrEgressRoute)
	}
	return r, nil
}

func (b *DockerBackend) routeState() (r EgressRoute, applied bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.route, b.routeApplied
}

// lockRoute serializes route changes. Lock order: this one, then a cleanupMu.
func (b *DockerBackend) lockRoute(ctx context.Context) (unlock func(), err error) {
	select {
	case b.routeLock <- struct{}{}:
		return func() { <-b.routeLock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// applyRoute stores r and removes the egress proxies of every other route. The
// caller holds lockRoute.
func (b *DockerBackend) applyRoute(ctx context.Context, r EgressRoute) error {
	b.mu.Lock()
	if b.routeApplied && b.route == r {
		b.mu.Unlock()
		return nil
	}
	b.route, b.routeApplied = r, false
	// A task added from here on gets its proxy with r.
	tasks := make([]*taskContainers, 0, len(b.tasks))
	for _, tc := range b.tasks {
		tasks = append(tasks, tc)
	}
	b.mu.Unlock()

	// The old route must not stay open because the caller went away, nor in all
	// tasks because one of them is slow.
	ctx, cancel := cleanupContext(ctx)
	defer cancel()
	errs := make([]error, len(tasks))
	var wg sync.WaitGroup
	for i, tc := range tasks {
		wg.Go(func() { errs[i] = b.removeOtherRouteProxy(ctx, tc, r) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("change of the egress route: %w", err)
	}
	b.mu.Lock()
	b.routeApplied = true
	b.mu.Unlock()
	return nil
}

// removeOtherRouteProxy removes the task's egress proxy unless this process built
// it for r. It goes by name: a proxy whose setup failed halfway has no ID here.
func (b *DockerBackend) removeOtherRouteProxy(ctx context.Context, tc *taskContainers, r EgressRoute) error {
	if err := tc.lockSetup(ctx); err != nil {
		return fmt.Errorf("task %s is busy: %w", tc.taskID, err)
	}
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	current := b.tasks[tc.taskID] == tc
	b.mu.Unlock()
	if !current || (tc.proxyID != "" && tc.proxyRoute == r) {
		return nil
	}
	tc.retireProxyAddr()
	if err := b.removeContainer(ctx, ProxyName(tc.taskID)); err != nil {
		return err
	}
	tc.forgetProxy()
	return nil
}

func refuseVPNRoute(r *EgressRoute) error {
	if r == nil {
		return nil
	}
	if err := ValidateEgressRoute(*r); err != nil {
		return err
	}
	if r.Mode == RouteVPN {
		return fmt.Errorf("%w: the Kubernetes backend does not support the VPN", ErrBadRequest)
	}
	return nil
}

// SetEgressRoute accepts the direct route, the only one of this backend.
func (b *KubernetesBackend) SetEgressRoute(_ context.Context, r EgressRoute) error {
	return refuseVPNRoute(&r)
}

// UseVPNResolver makes the DNS relay of artex-vpn the only resolver of p. It takes
// the server from UseUpstreamProxy, which has to come first: that call looks up the
// name of artex-vpn, which only Docker's DNS knows.
func (p *EgressPolicy) UseVPNResolver() error {
	if p.upstream == nil || p.upstream.scheme != "socks5" {
		return errors.New(EnvEgressVPNDNS + " needs a socks5 proxy in " + EnvEgressUpstreamProxy)
	}
	r := vpnapi.Resolver(&url.URL{Host: p.upstream.addr.String(), User: p.upstream.user})
	p.Resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
		// A rooted name does not go through the search domains of this network.
		if !strings.HasSuffix(host, ".") {
			host += "."
		}
		ips, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			// The error reaches the worker, and names servers of this network.
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return nil, errors.New("no such host")
			}
			return nil, errors.New("no answer from the DNS of the VPN")
		}
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return ips, nil
	}
	return nil
}
