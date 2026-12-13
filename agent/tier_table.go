package agent

import "strings"

// Tier is the cost/quality grade a step of a given category should run on,
// under the cyber-classifier re-tier scheme (design decision #6, approach A):
// refusals concentrate on offensive claude traffic, so claude pools may route
// by category while pools without a classifier signal stay on the cheapest
// grade. Tiers are advisory: rebinding a lane to a tier is an operator action
// over the profile tiers, the table only says where each category belongs.
type Tier string

const (
	TierFrontier  Tier = "frontier"  // top-grade model: offensive steps on claude
	TierWorkhorse Tier = "workhorse" // mid-grade model: defensive steps on claude
	TierVolume    Tier = "volume"    // cheapest grade: routine steps, and anything non-claude
)

// IsClaudeProvider reports whether a provider label or model string belongs to
// the Anthropic family that carries the cyber-classifier. It accepts any
// claude-* model name plus the plain "anthropic"/"claude" labels (advisory
// output); everything else has no classification signal.
func IsClaudeProvider(provider string) bool {
	p := strings.ToLower(strings.TrimSpace(provider))
	return strings.HasPrefix(p, "claude-") || p == "claude" || p == "anthropic"
}

// TierFor maps one step category onto its tier for a provider. Non-claude
// providers always get TierVolume; unknown or empty categories get TierVolume
// too (conservative: never pay frontier for a step we cannot classify).
func TierFor(cat StepCategory, provider string) Tier {
	if !IsClaudeProvider(provider) {
		return TierVolume
	}
	switch cat {
	case StepOffensive:
		return TierFrontier
	case StepDefensive:
		return TierWorkhorse
	default: // StepRoutine, empty, unknown
		return TierVolume
	}
}
