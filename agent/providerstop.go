package agent

import (
	"context"
	"iter"
	"sync"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// IsRefusalStop reports whether a provider stop reason means the provider's
// safety system declined the request rather than the model ending its turn.
// Anthropic returns stop_reason "refusal" with an empty or partial message;
// OpenAI-compatible endpoints return finish_reason "content_filter", which Norma
// passes through unmapped.
func IsRefusalStop(stopReason string) bool {
	return llmpolicy.IsRefusalStop(stopReason)
}

// displayStopReason returns the stop reason for logs and errors. The value is free
// text of the provider, so only the documented reasons of the Anthropic and
// OpenAI APIs are shown.
func displayStopReason(stopReason string) string {
	switch stopReason {
	case "":
		return "none"
	case "end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal", "model_context_window_exceeded",
		"stop", "length", "tool_calls", "function_call", "content_filter":
		return stopReason
	}
	return "other"
}

// stopTracker keeps the stop reason of the latest model call of one run. The
// harness does not expose it: a refused turn has no text and no tool calls, so it
// ends as ReasonCompleted, the same as a model that chose to stop.
type stopTracker struct {
	mu   sync.Mutex
	last string
}

func (t *stopTracker) set(stopReason string) {
	t.mu.Lock()
	t.last = stopReason
	t.mu.Unlock()
}

func (t *stopTracker) get() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

type stopTrackerKey struct{}

// WithStopTracker attaches a fresh stop tracker to ctx and subscribes it to the
// LLM recorder's stop sink, so every model call made under the returned context
// updates it. captureRunSession installs one per run; a nested run gets its own.
func WithStopTracker(ctx context.Context) context.Context {
	t := &stopTracker{}
	ctx = context.WithValue(ctx, stopTrackerKey{}, t)
	return llmrec.WithStopSink(ctx, t.set)
}

// LastStopReason returns the stop reason of the latest model call made under ctx
// by the run that owns it, or "" when none was observed.
func LastStopReason(ctx context.Context) string {
	if t, _ := ctx.Value(stopTrackerKey{}).(*stopTracker); t != nil {
		return t.get()
	}
	return ""
}

// stopObservingProvider wraps a provider and keeps the stop reason of its latest
// call, for runs whose context stop tracker the caller cannot read (the goal
// decomposer runs through captureRunSession, which installs its own tracker).
type stopObservingProvider struct {
	llm.Provider
	mu   sync.Mutex
	last string
}

func (p *stopObservingProvider) set(stop string) {
	p.mu.Lock()
	p.last = stop
	p.mu.Unlock()
}

// Last returns the stop reason of the latest call ("" when none was reported).
func (p *stopObservingProvider) Last() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

func (p *stopObservingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, stop, u, err := p.Provider.Complete(ctx, req)
	if err == nil {
		p.set(stop)
	}
	return m, stop, u, err
}

func (p *stopObservingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		stop := ""
		for ev, err := range p.Provider.Stream(ctx, req) {
			if ev.StopReason != "" {
				stop = ev.StopReason
			}
			if !yield(ev, err) {
				return
			}
		}
		p.set(stop)
	}
}
