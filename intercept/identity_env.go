package intercept

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

// Onda 8 (E3) — the env contract that carries a task's session identity from
// the scoped call sites (Bash tool env on worker/planner, the exec shim
// allowlist) down to artex-exec-wrap, which turns it into per-bin flags when
// the argv's origins match the engagement. Same gate semantics as
// ApplyTargetIdentity minus the per-URL origin decision: the env is built
// BEFORE any bin argv exists, so the origin gate lives on the wrap side (it
// receives the allowlist too and ships deterministic values).
const (
	EnvIdentityUserAgent = "ARTEX_IDENTITY_USER_AGENT"
	EnvIdentityHeaders   = "ARTEX_IDENTITY_HEADERS" // raw-url-base64 of JSON{name:value}
	EnvIdentityOrigins   = "ARTEX_IDENTITY_ORIGINS" // comma-separated, sorted
)

// IdentityEnvFor returns the identity env for a scoped task lane, or nil when
// the context carries no scope, no task, a conversation lane, or an identity
// with nothing to declare. User-Agent inside the pinned header map is dropped
// (wave-4 parity: the UA has its own precedence rule on every lane).
func IdentityEnvFor(ctx context.Context) map[string]string {
	scope, ok := TargetScopeFromContext(ctx)
	if !ok || scope.TaskID == "" || scope.ConversationID != 0 {
		return nil
	}
	id := scope.AssessmentIdentity
	out := make(map[string]string, 3)
	if ua := id.UserAgent(); ua != "" {
		out[EnvIdentityUserAgent] = ua
	}
	if h := id.Headers(); len(h) > 0 {
		clone := make(map[string]string, len(h))
		for k, v := range h {
			if strings.EqualFold(k, "User-Agent") {
				continue
			}
			clone[k] = v
		}
		if len(clone) > 0 {
			if raw, err := json.Marshal(clone); err == nil {
				out[EnvIdentityHeaders] = base64.RawURLEncoding.EncodeToString(raw)
			}
		}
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
