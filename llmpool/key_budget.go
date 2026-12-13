package llmpool

import (
	"context"
	"sync/atomic"
)

// Rotation-retry budget for one logical LLM call, shared across the
// layered retries (SDK × keyring rotation × pool failover) so a logical
// call cannot multiply into an unbounded number of provider attempts.
// It lives here (not in agent) because both the pool and agent's
// keyRingTransport need it and llmpool must not import agent (agent's
// tests import llmpool, which would cycle).
type keyAttemptBudget struct{ remaining atomic.Int32 }

type keyAttemptBudgetCtxKey struct{}

// DefaultKeyAttemptBudget is installed by Stream/Complete when the caller
// did not set a budget.
const DefaultKeyAttemptBudget = 12

// WithKeyAttemptBudget returns ctx carrying a rotation-retry budget of n,
// unless ctx already carries one (the outermost caller's budget wins).
func WithKeyAttemptBudget(ctx context.Context, n int) context.Context {
	if ctx == nil || ctx.Value(keyAttemptBudgetCtxKey{}) != nil {
		return ctx
	}
	if n < 0 {
		n = 0
	}
	b := &keyAttemptBudget{}
	b.remaining.Store(int32(n))
	return context.WithValue(ctx, keyAttemptBudgetCtxKey{}, b)
}

// ConsumeKeyAttempt spends one rotation retry from ctx's budget. It
// reports false only when a budget is present and exhausted; with no
// budget in ctx it always reports true (unbounded, per-RoundTrip caps
// still apply in the ring transport).
func ConsumeKeyAttempt(ctx context.Context) bool {
	if ctx == nil {
		return true
	}
	b, _ := ctx.Value(keyAttemptBudgetCtxKey{}).(*keyAttemptBudget)
	if b == nil {
		return true
	}
	for {
		cur := b.remaining.Load()
		if cur <= 0 {
			return false
		}
		if b.remaining.CompareAndSwap(cur, cur-1) {
			return true
		}
	}
}
