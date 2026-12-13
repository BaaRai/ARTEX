package intercept

import (
	"context"
	"sort"
	"strings"
)

// Identity lane (T4) — the env contract that carries a task's session identity
// from the scoped call sites (Bash tool env on worker/planner, the exec shim
// allowlist) down to the worker-side identity shims, which turn it into
// per-bin flags when the argv's origins match the engagement. Same gate
// semantics as ApplyTargetIdentity minus the per-URL origin decision: the env
// is built BEFORE any bin argv exists, so the origin gate lives on the shim
// side (it receives the allowlist too and ships deterministic values).
const (
	EnvIdentityUserAgent = "ARTEX_IDENTITY_USER_AGENT"
	EnvIdentityOrigins   = "ARTEX_IDENTITY_ORIGINS" // comma-separated, sorted
)

// IdentityEnvFor returns the identity env for a scoped task lane, or nil when
// the context carries no scope, no task, a conversation lane, or an identity
// with nothing to declare.
func IdentityEnvFor(ctx context.Context) map[string]string {
	scope, ok := TargetScopeFromContext(ctx)
	if !ok || scope.TaskID == "" || scope.ConversationID != 0 {
		return nil
	}
	id := scope.AssessmentIdentity
	out := make(map[string]string, 2)
	if ua := id.UserAgent(); ua != "" {
		out[EnvIdentityUserAgent] = ua
	}
	if origins := id.OriginList(); len(origins) > 0 {
		sorted := append([]string(nil), origins...)
		sort.Strings(sorted)
		out[EnvIdentityOrigins] = strings.Join(sorted, ",")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
