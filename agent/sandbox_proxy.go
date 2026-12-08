package agent

import (
	"net/netip"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/intercept"
)

var (
	sandboxProxyMu sync.RWMutex
	// sandboxProxies maps a task ID to the hosts its sandbox egress proxy
	// answers on: its name, and each address the runner reported for it.
	sandboxProxies = map[string]map[string]bool{}
)

// recordSandboxProxy records hosts of a task's sandbox egress proxy. Every
// connection of the worker goes through that proxy, so it is infrastructure
// and never task scope. Only a task ID is recorded: the scope writers key on
// the task, and a retest sandbox ID never names one.
func recordSandboxProxy(taskID string, hosts ...string) {
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return
	}
	sandboxProxyMu.Lock()
	defer sandboxProxyMu.Unlock()
	set := sandboxProxies[taskID]
	if set == nil {
		set = map[string]bool{}
		sandboxProxies[taskID] = set
	}
	for _, h := range hosts {
		if key, ok := sandboxProxyKey(h); ok {
			set[key] = true
		}
	}
}

// isSandboxProxy reports whether raw (a host, host:port, URL, IP literal or
// single-address CIDR) is the task's own sandbox egress proxy.
func isSandboxProxy(taskID int64, raw string) bool {
	key, ok := sandboxProxyKey(raw)
	if !ok {
		return false
	}
	sandboxProxyMu.RLock()
	defer sandboxProxyMu.RUnlock()
	return sandboxProxies[strconv.FormatInt(taskID, 10)][key]
}

// notSandboxProxy returns v, or "" when v names the task's own sandbox egress
// proxy.
func notSandboxProxy(taskID int64, v string) string {
	if isSandboxProxy(taskID, v) {
		return ""
	}
	return v
}

func sandboxProxyKey(raw string) (string, bool) {
	t, ok := intercept.NormalizeTarget(raw)
	if !ok {
		return "", false
	}
	if p, err := netip.ParsePrefix(t.Host); err == nil && p.IsSingleIP() {
		return p.Addr().String(), true
	}
	return t.Host, true
}
