package llmpolicy

import (
	"context"
	"strings"
)

type stopOnRefusalKey struct{}

// WithStopOnRefusal marks the calls under ctx as final once a provider refuses
// them, by an error or by a refusal stop reason: the request is not sent again,
// and no other profile gets it. Without the mark a refusal fails over (see
// IsContentPolicyRefusal and IsRefusalStop).
func WithStopOnRefusal(ctx context.Context) context.Context {
	return context.WithValue(ctx, stopOnRefusalKey{}, true)
}

// StopOnRefusal reports whether ctx comes from WithStopOnRefusal.
func StopOnRefusal(ctx context.Context) bool {
	return ctx.Value(stopOnRefusalKey{}) != nil
}

// StopsOnRefusal reports whether err is a provider refusal that ends a call made
// under a WithStopOnRefusal context.
func StopsOnRefusal(ctx context.Context, err error) bool {
	return StopOnRefusal(ctx) && IsContentPolicyRefusal(err)
}

// IsContentPolicyRefusal reports whether a 400 is a provider content/safety
// refusal (which a different model may not share) rather than a malformed
// request. Such a refusal is worth failing over to a non-refusing fallback.
//
// It matches the specific error codes providers return when they decline a
// prompt on content/safety grounds, not loose words. In particular it does NOT
// match request-shape 400s that merely contain the word "safety" — OpenAI's
// safety_identifier parameter or Gemini's safety_settings — which fail
// identically everywhere and must not trigger failover.
func IsContentPolicyRefusal(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{
		"cyber_policy",             // OpenAI offensive-security refusal
		"content_policy_violation", // OpenAI moderation refusal
		"invalid_prompt",           // OpenAI flagged-prompt refusal
		"content_filter",           // Azure OpenAI content filter (ResponsibleAIPolicyViolation)
	} {
		if strings.Contains(s, code) {
			return true
		}
	}
	return false
}
