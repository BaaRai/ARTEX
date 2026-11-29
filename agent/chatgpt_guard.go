package agent

import (
	"context"
	"errors"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// A ChatGPT-plan carrier is private Responses state, not Anthropic thinking.
// Other providers must fail rather than silently discard it or send it as a
// different provider's opaque data after a profile switch or failover.
var errForeignPlanState = errors.New("conversation contains ChatGPT plan state; use the same profile or start a new conversation")

func hasPlanState(req llm.CompletionRequest) bool {
	for _, msg := range req.Messages {
		for _, block := range msg.Content {
			if block.Type == llm.BlockRedactedThinking && strings.HasPrefix(block.Data, planCarrier) {
				return true
			}
		}
	}
	return false
}

type foreignPlanGuard struct{ inner llm.Provider }

func (g foreignPlanGuard) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if hasPlanState(req) {
		return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, errForeignPlanState) }
	}
	return g.inner.Stream(ctx, req)
}

func (g foreignPlanGuard) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if hasPlanState(req) {
		return llm.Message{}, "", llm.Usage{}, errForeignPlanState
	}
	return g.inner.Complete(ctx, req)
}
