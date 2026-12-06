package agent

import (
	"context"
	"fmt"
)

// Onda 3.1 (effort-aware fan-out): the per-round add_intent cap travels on
// ctx exactly like StepCategory (step_category.go) — no tool-schema change,
// read at decision time by the tool handler and the situational assembly.
// 0 (default) = uncapped: byte-parity with today's prompt-only "at most 4"
// advisory (plannerDefaultTmpl submit step).
type fanoutCapKey struct{}

// WithFanoutCap marks ctx with the maximum number of intents add_intent
// accepts this round. Values ≤ 0 mean uncapped.
func WithFanoutCap(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, fanoutCapKey{}, n)
}

// FanoutCapFrom returns the effective fan-out cap carried by ctx (0 = uncapped).
func FanoutCapFrom(ctx context.Context) int {
	if n, ok := ctx.Value(fanoutCapKey{}).(int); ok && n > 0 {
		return n
	}
	return 0
}

// renderFanoutCapLine renders the situational-block line telling the planner
// its binding cap for this round. Uncapped ⇒ "" (keeps prompts byte-stable).
func renderFanoutCapLine(capN int) string {
	if capN <= 0 {
		return ""
	}
	return fmt.Sprintf("\n\n**Effort-zone fan-out cap (binding)**: add_intent accepts at most %d intent(s) this round — rank by value; overflow items come back with id=0 and the result carries a \"capped\" warning. Re-submit dropped directions next round only if still uncovered.\n", capN)
}
