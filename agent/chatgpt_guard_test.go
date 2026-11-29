package agent

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type guardProbe struct{ calls int }

func (p *guardProbe) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	return func(func(llm.StreamEvent, error) bool) {}
}
func (p *guardProbe) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestForeignPlanStateIsNotSentToOtherProviders(t *testing.T) {
	inner := &guardProbe{}
	p := foreignPlanGuard{inner: inner}
	req := llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockRedactedThinking, Data: planCarrier + `{}`}}}}}
	if _, _, _, err := p.Complete(context.Background(), req); err == nil {
		t.Fatal("Complete accepted foreign plan state")
	}
	var gotErr error
	for _, err := range p.Stream(context.Background(), req) {
		gotErr = err
	}
	if gotErr == nil || inner.calls != 0 {
		t.Fatalf("Stream error=%v, delegated calls=%d", gotErr, inner.calls)
	}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); err != nil || inner.calls != 1 {
		t.Fatalf("ordinary request: error=%v, delegated calls=%d", err, inner.calls)
	}
}
