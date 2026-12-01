package agent

import (
	"context"
	"github.com/Autumn-27/artex/accessaudit"
)

func executionProxyEnv(ctx context.Context, agentKey, proxyAddr, caCert string) ([]string, func()) {
	// The runner owns the worker's scope-enforcing proxy and trust store. A
	// panel-local proxy/CA is neither reachable nor mounted in that container.
	if SandboxRequired() {
		return nil, func() {}
	}
	ctx = accessaudit.WithIdentity(ctx, func(i *accessaudit.Identity) {
		if i.Agent == "" {
			i.Agent = agentKey
		}
	})
	proxyAddr, caCert, release := accessaudit.ExecutionProxy(ctx, proxyAddr, caCert)
	return proxyEnv(proxyAddr, caCert), release
}
