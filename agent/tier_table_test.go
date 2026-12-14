package agent

import "testing"

// Golden table for the onda 2.2 re-tier mapping. The cyber-classifier only
// exists on the Anthropic ("claude-") side: claude pools get the
// category-based tier split, every other provider stays on volume (cheapest)
// because its traffic carries no classification signal at all.
func TestTierForGolden(t *testing.T) {
	cases := []struct {
		cat      StepCategory
		provider string
		want     Tier
	}{
		{StepOffensive, "claude-opus-4-8", TierFrontier},
		{StepOffensive, "claude-sonnet-5-5", TierFrontier},
		{StepOffensive, "claude-sonnet-4-6", TierFrontier},
		{StepOffensive, "anthropic", TierFrontier},
		{StepOffensive, "ANTHROPIC", TierFrontier}, // case-insensitive label
		{StepOffensive, "deepseek-flash", TierVolume},
		{StepOffensive, "gpt-5", TierVolume},
		{StepOffensive, "haiku-4-5", TierVolume}, // alias without claude- prefix: no signal -> volume
		{StepDefensive, "claude-sonnet-4-6", TierWorkhorse},
		{StepDefensive, "anthropic", TierWorkhorse},
		{StepDefensive, "deepseek-flash", TierVolume},
		{StepRoutine, "claude-opus-4-8", TierVolume},
		{StepRoutine, "claude-sonnet-4-6", TierVolume},
		{StepRoutine, "gpt-5", TierVolume},
		{"", "claude-opus-4-8", TierVolume},                      // empty = unclassified -> conservative
		{StepCategory("mystery"), "claude-opus-4-8", TierVolume}, // unknown category -> conservative
	}
	for _, tc := range cases {
		if got := TierFor(tc.cat, tc.provider); got != tc.want {
			t.Errorf("TierFor(%q, %q) = %v, want %v", tc.cat, tc.provider, got, tc.want)
		}
	}
}

func TestIsClaudeProvider(t *testing.T) {
	for _, yes := range []string{"claude-opus-4-8", "Claude-Sonnet-4-6", "claude-haiku-x", "anthropic", "ANTHROPIC"} {
		if !IsClaudeProvider(yes) {
			t.Errorf("IsClaudeProvider(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{"deepseek-flash", "gpt-5", "haiku-4-5", "", "anthropicX"} {
		if IsClaudeProvider(no) {
			t.Errorf("IsClaudeProvider(%q) = true, want false", no)
		}
	}
}
