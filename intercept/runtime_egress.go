package intercept

import (
	"context"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type runtimeEgressKey struct{}

// WithRuntimeEgress marks mandatory sandbox execution. Only trusted context
// setup may set this; tool arguments cannot opt out of the target gate. It
// applies to Bash preflight and rendered command/script handlers, never to a
// custom tool's generic preflight: its kind can change during an intent.
func WithRuntimeEgress(ctx context.Context) context.Context {
	return context.WithValue(ctx, runtimeEgressKey{}, true)
}

func runtimeEgressOwnsCall(ctx context.Context, tool string, input []byte) bool {
	if inner, _, ok := UnwrapExtraTool(tool, input); ok {
		tool = inner
	}
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	return enabled && tool == "Bash"
}

// runtimeEgressMayOwnCall skips only task-scoped calls with no enabled block
// rules or task allow rules. The proxy's allowlist includes task allow rules,
// but those do not replace a target-gate pin; retain the classic scan for them.
// Until #821 covers runtime denies, all block kinds also require the scan.
func (i *Interceptor) runtimeEgressMayOwnCall(ctx context.Context, scope TargetScope) (bool, TargetResult) {
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	if !enabled {
		return false, TargetResult{}
	}
	ref, err := scope.ref()
	if err != nil || ref.TaskID <= 0 {
		// Retests use a conversation scope despite their sandbox identity.
		// Preserve the normal gate, including commands with no declared target.
		return false, TargetResult{}
	}
	if i == nil || i.targets == nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: policy unavailable"}
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: cannot read block policy"}
	}
	for _, rule := range rules {
		if rule.Enabled {
			return false, TargetResult{}
		}
	}
	allows, err := i.targets.TaskAllowRules(ref)
	if err != nil {
		return false, TargetResult{Code: TargetGateUnavailable, Reason: "runtime egress: cannot read task allow policy"}
	}
	for _, rule := range allows {
		if rule.Enabled {
			return false, TargetResult{}
		}
	}
	return true, TargetResult{}
}

// ownEgressProxyKeys lists the task's own egress proxy, on its HTTP and SOCKS
// ports, for a call the sandbox runs. The worker reaches the network only
// through that proxy, which applies the task's egress policy itself, so it is
// infrastructure and never a target to approve: the panel cannot even resolve
// its name, which exists only on the task network.
func ownEgressProxyKeys(ctx context.Context, ref db.TargetScopeRef) []string {
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	if !enabled || ref.TaskID <= 0 {
		return nil
	}
	host := sandbox.ProxyContainerName(strconv.FormatInt(ref.TaskID, 10))
	return []string{db.TargetKey(host, sandbox.DefaultProxyPort), db.TargetKey(host, sandbox.DefaultSocksPort)}
}
