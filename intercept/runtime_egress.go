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

// workerCommandTool reports whether tool runs its command in the sandbox
// worker: Bash and the interactive shell. Monitor runs in the panel and is not
// offered while the sandbox is required.
func workerCommandTool(tool string, input []byte) bool {
	if inner, _, ok := UnwrapExtraTool(tool, input); ok {
		tool = inner
	}
	switch tool {
	case "Bash", "shell_open", "shell_send":
		return true
	}
	return false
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

// ownProxyExemptions are the HTTP and SOCKS ports of the task's own egress
// proxy, for a call the sandbox runs for that task. The worker reaches the
// network only through that proxy, which enforces the task's egress policy
// itself, and its name resolves only on the task network: an approval for it
// could never succeed.
func ownProxyExemptions(ctx context.Context, ref db.TargetScopeRef) []string {
	enabled, _ := ctx.Value(runtimeEgressKey{}).(bool)
	if !enabled || ref.TaskID <= 0 {
		return nil
	}
	name := sandbox.ProxyName(strconv.FormatInt(ref.TaskID, 10))
	return []string{db.TargetKey(name, sandbox.DefaultProxyPort), db.TargetKey(name, sandbox.DefaultSocksPort)}
}
