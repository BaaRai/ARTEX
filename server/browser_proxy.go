package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// browserLookupNetIP resolves one browser target host to its addresses. It is a
// variable so tests can exercise a DNS answer that rebinds to a local address.
var browserLookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip.Unmap().WithZone("")}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// browserResolveAllowedTarget resolves host once and refuses any answer that is
// loopback, unspecified, link-local, multicast, metadata or otherwise local.
// All validated addresses are returned so the connection can try them in order
// without resolving the hostname again (DNS rebinding cannot swap in a local
// address between this check and the upstream connect).
func browserResolveAllowedTarget(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := browserLookupNetIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("cannot resolve %s", host)
	}
	out := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap().WithZone("")
		if !ip.IsValid() || browserHardDeniedHostName(ip.String()) {
			return nil, fmt.Errorf("%s resolves to a local or platform address", host)
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out, nil
}

// browserProxyForTask returns a browser proxy listener dedicated to one task,
// or nil when traffic capture is off (the browser then keeps its normal proxy
// configuration). It fails closed when the recording proxy is available but
// the listener cannot be created.
func (s *Server) browserProxyForTask(taskID string) (*traffic.BrowserProxy, error) {
	if s == nil || s.m == nil || s.m.traffic == nil || !s.m.TrafficEnabled() {
		return nil, nil
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || taskID == "0" {
		return nil, nil
	}
	bp, err := traffic.StartBrowserProxy(traffic.BrowserProxyConfig{
		Traffic:     s.m.traffic,
		TaskID:      taskID,
		Dial:        s.m.browserTaskPinDial(taskID),
		NoiseFilter: s.m.browserTaskNoiseFilter(taskID),
		// Direct Chromium rejects userinfo in --proxy-server; it authenticates
		// by reaching this task-dedicated loopback listener on its bare URL.
		AllowUnauthenticated: true,
	})
	if err != nil {
		return nil, err
	}
	return bp, nil
}

// browserTaskPinDial is the upstream policy decision for every target a
// task's browser opens through the recording proxy. It applies the task's
// sandbox egress policy when ARTEX_SANDBOX=required and the task TargetGate
// for every browser hop, and refuses localhost/platform/LLM hosts outright so
// a rendered SPA request, XHR or WebSocket handshake cannot reach panel-local
// services or an LLM gateway.
func (m *Manager) browserTaskPinDial(taskID string) traffic.PinDial {
	taskID = strings.TrimSpace(taskID)
	return func(ctx context.Context, network, target string, open traffic.DialFunc) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			return nil, fmt.Errorf("browser egress denied: invalid target %q", target)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("browser egress denied: invalid port in %q", target)
		}
		if m == nil {
			return nil, fmt.Errorf("browser egress denied: task manager unavailable")
		}
		if m.browserHardDeniedHost(host) {
			return nil, fmt.Errorf("browser egress denied: %s is a local or platform host", host)
		}
		task, ok := m.Task(taskID)
		if !ok || task == nil {
			return nil, fmt.Errorf("browser egress denied: task %s not found", taskID)
		}
		if ctx == nil {
			ctx = context.Background()
		}
		var pinnedIPs []netip.Addr
		if agent.SandboxRequired() {
			info, err := taskSandboxRunInfoChecked(m.pg, m.dir, taskID)
			if err != nil {
				return nil, fmt.Errorf("browser egress denied: %w", err)
			}
			sbCtx := agent.WithSandboxRunInfo(ctx, info)
			pol := agent.SandboxEgressPolicy(sbCtx)
			pinnedIP, err := pol.Check(sbCtx, host, port, "browser")
			if err != nil {
				return nil, fmt.Errorf("browser egress denied: %w", err)
			}
			pinnedIP = pinnedIP.Unmap().WithZone("")
			if !pinnedIP.IsValid() {
				return nil, fmt.Errorf("browser egress denied: no validated address for %s", host)
			}
			pinnedIPs = []netip.Addr{pinnedIP}
			ctx = intercept.WithSandboxIdentity(sbCtx, host, pinnedIP)
		} else {
			ips, err := browserResolveAllowedTarget(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("browser egress denied: %w", err)
			}
			pinnedIPs = ips
			// Keep the hostname in the target-gate context while dialing only the
			// validated addresses, so domain approvals and asset rules still match
			// and a name that rebinds after this lookup cannot redirect the connection.
			ctx = intercept.WithSandboxIdentities(ctx, host, ips)
		}
		portStr = strconv.Itoa(port)
		addr := net.JoinHostPort(pinnedIPs[0].String(), portStr)
		// A browser connection cannot block for the tool-call wait bound: gate
		// checks still open/reference the approval request, and fail fast so
		// navigation/XHR retries after the operator decides.
		scope := task.targetScope(0)
		gateCtx := intercept.WithTargetScope(ctx, scope)
		openDial := func(dctx context.Context, network, dialAddr string) (net.Conn, error) {
			start := 0
			if h, p, err := net.SplitHostPort(dialAddr); err == nil && p == portStr {
				if ip, perr := netip.ParseAddr(h); perr == nil {
					ip = ip.Unmap().WithZone("")
					for i, candidate := range pinnedIPs {
						if candidate == ip {
							start = i
							break
						}
					}
				}
			}
			var last error
			for i := start; i < len(pinnedIPs); i++ {
				conn, err := open(dctx, network, net.JoinHostPort(pinnedIPs[i].String(), portStr))
				if err == nil {
					return conn, nil
				}
				last = err
			}
			if last == nil {
				last = fmt.Errorf("browser egress denied: no validated address for %s", host)
			}
			return nil, last
		}
		return intercept.PinnedDialerVia("Browser", true, openDial)(gateCtx, network, addr)
	}
}

func (m *Manager) browserTaskNoiseFilter(taskID string) func(host, path string) bool {
	return func(host, path string) bool {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(host), "."), "www.google.com") && path == "" &&
			m.browserTaskScopeAllowsHost(taskID, host) {
			return false
		}
		return traffic.IsChromiumBackgroundNoise(host, path)
	}
}

func (m *Manager) browserTaskScopeAllowsHost(taskID, host string) bool {
	if m == nil {
		return false
	}
	info, err := taskSandboxRunInfoChecked(m.pg, m.dir, strings.TrimSpace(taskID))
	if err != nil {
		return false
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		return false
	}
	return pol.HostInScope(host)
}

func browserHostFromEndpoint(raw string) string {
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
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

func browserHardDeniedHostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		addr = addr.Unmap().WithZone("")
		return sandbox.IsNeverAllowedIP(addr) || addr.IsLoopback() || addr.IsUnspecified() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast()
	}
	return false
}

// browserHardDeniedHost refuses localhost/loopback/link-local/metadata names
// and every configured LLM gateway host, independently of whether the task's
// TargetGate or sandbox scope would otherwise ask for approval.
func (m *Manager) browserHardDeniedHost(host string) bool {
	if browserHardDeniedHostName(host) {
		return true
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if m != nil && m.pg != nil {
		profiles, err := m.pg.ListProfiles()
		if err != nil {
			// Fail closed: without the profile list the LLM gateway hosts
			// cannot be excluded from browser egress.
			return true
		}
		for _, p := range profiles {
			if ph := browserHostFromEndpoint(p.BaseURL); ph != "" && ph == h {
				return true
			}
		}
	}
	for _, env := range []string{"ARTEX_LLM_BASE_URL", "LLM_BASE_URL"} {
		if ph := browserHostFromEndpoint(os.Getenv(env)); ph != "" && ph == h {
			return true
		}
	}
	return false
}
