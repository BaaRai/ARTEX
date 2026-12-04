package intercept

import "net/http"

// ApplyAssessmentUserAgent adds the task's configured identifier to a target
// request. An explicitly supplied User-Agent, including an empty one, takes
// precedence. It reports whether it inserted the identifier.
//
// Superseded by ApplyTargetIdentity (onda 4), which also pins the identity's
// engagement headers; kept as a thin alias so existing callers and pinning
// tests observe unchanged UA behavior.
func ApplyAssessmentUserAgent(req *http.Request) bool {
	return ApplyTargetIdentity(req)
}
