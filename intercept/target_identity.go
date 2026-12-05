package intercept

import "net/http"

// ApplyTargetIdentity is the single decision point that stamps a target-facing
// request with the task's session identity: the configured assessment
// User-Agent PLUS its pinned engagement headers, applied atomically so every
// stdlib-lane request of one target session carries the same declared face.
//
// Pinned precedence (onda 4): explicit (tool/curl) > assessment identity >
// profile-env UA. An explicitly supplied User-Agent — the header present on
// the request, even empty — means the caller declared its own face, so the
// whole identity stays out. The profile-env UA lives in the egress transport
// and only fills a still-empty header later in the chain; this runs first,
// which is what makes the ordering hold without a shared state.
//
// Pinned headers follow the same gate (task scope, non-conversation lane,
// origin allowlist) and never override a header the request already carries.
// Returns whether the identity was applied.
func ApplyTargetIdentity(req *http.Request) bool {
	if req == nil {
		return false
	}
	scope, ok := TargetScopeFromContext(req.Context())
	if !ok || scope.TaskID == "" || scope.ConversationID != 0 || !scope.AssessmentIdentity.AllowsOrigin(req.URL) {
		return false
	}
	if _, explicit := req.Header["User-Agent"]; explicit {
		return false
	}
	id := scope.AssessmentIdentity
	if ua := id.UserAgent(); ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range id.Headers() {
		if len(req.Header.Values(k)) == 0 {
			req.Header.Set(k, v)
		}
	}
	return true
}
