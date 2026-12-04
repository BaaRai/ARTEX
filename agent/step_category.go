package agent

import "context"

// StepCategory classifies an LLM step by how exposed its content is to the
// cyber-classifier on the Anthropic side. Offensive steps act directly on the
// target (exploitation-flavored prompts) and are the ones the classifier
// rejects most often; routine steps (planning, bookkeeping, orchestration) are
// almost never refused. The distinction feeds the refusal fallback ladder
// (refusal_fallback.go): offensive steps may escalate onto a stronger model,
// routine steps go straight to the cheap fallback.
type StepCategory string

const (
	StepRoutine   StepCategory = "routine"
	StepOffensive StepCategory = "offensive"
	// StepDefensive marks verification/stability-oriented steps. It exists so
	// the cost re-tier table (tier_table.go) has a non-frontier quality slot;
	// no step emitter classifies defensive yet (escalation stays
	// offensive-only), and adding emitters later is purely additive.
	StepDefensive StepCategory = "defensive"
)

type stepCategoryKey struct{}

// WithStepCategory marks ctx with the category of the step about to run. The
// value travels with the request context down to the HTTP transport, so the
// refusal ladder can read it at decision time without any request-body change.
func WithStepCategory(ctx context.Context, c StepCategory) context.Context {
	return context.WithValue(ctx, stepCategoryKey{}, c)
}

// StepCategoryFrom returns the step category carried by ctx. A missing or
// empty value defaults to StepRoutine — conservative by design: a step we
// cannot classify must never be escalated onto the most expensive model.
func StepCategoryFrom(ctx context.Context) StepCategory {
	if c, ok := ctx.Value(stepCategoryKey{}).(StepCategory); ok && c != "" {
		return c
	}
	return StepRoutine
}

// CategoryForAgentKey maps a built-in agent key to its step category. Only
// roles whose steps act directly on the target (worker intents, solo pentest
// agent) are offensive; planners, goal writers, the main agent, the auto
// operator and anything unknown stay routine.
func CategoryForAgentKey(key string) StepCategory {
	switch key {
	case "worker", "pentest":
		return StepOffensive
	default:
		return StepRoutine
	}
}
