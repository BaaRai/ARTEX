package agent

import (
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/internal/egressroute"
)

var globalProxyNow atomic.Pointer[func() string]

// FollowGlobalProxy makes the tools of runs in progress use the global proxy that
// now returns, instead of the one their run started with. Without that, a run that
// started on the VPN, when there is no proxy, would go on directly after a proxy
// has replaced the VPN. It has an effect only while egressroute.Enabled. nil ends
// it.
func FollowGlobalProxy(now func() string) {
	if now == nil {
		globalProxyNow.Store(nil)
		return
	}
	globalProxyNow.Store(&now)
}

// currentProxy returns the proxy for a call of a tool whose run started with proxy
// and caCert. With a caCert that is the recording proxy, which follows the global
// proxy itself. Read the route (egressroute.Pin) before: the new proxy is known
// before the route leaves the VPN.
func currentProxy(proxy, caCert string) string {
	now := globalProxyNow.Load()
	if caCert != "" || now == nil || !egressroute.Enabled() {
		return proxy
	}
	return strings.TrimSpace((*now)())
}

// currentProxyEnv is currentProxy for the environment of the commands of a run. An
// environment without a proxy would let them go out directly, so the old proxy stays
// when there is none now. It returns nil if env is right.
func currentProxyEnv(env []string) []string {
	if SandboxRequired() {
		return nil // the proxy container of the task decides
	}
	old, caCert := "", ""
	for _, kv := range env {
		switch name, value, _ := strings.Cut(kv, "="); {
		case isBashProxyEnvVar(name):
			old = value
		case name == "NODE_EXTRA_CA_CERTS":
			caCert = value
		}
	}
	proxy := currentProxy(old, caCert)
	if proxy == "" || proxy == old {
		return nil
	}
	next := slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return isBashProxyEnvVar(name) || name == "NODE_USE_ENV_PROXY"
	})
	return append(next, proxyEnv(proxy, "")...)
}
