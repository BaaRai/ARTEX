package llmpool

import (
	"context"
	"iter"

	"github.com/Autumn-27/norma/llm"
)

// Limit caps how many requests a bare provider runs at once. It is the
// single-profile counterpart of Pool.SetMaxInflight: the pool only exists when
// there is something to fail over to, so without this wrapper the cap would
// silently disappear on a one-profile install — the case where twenty agents
// hitting one endpoint hurt most.
func Limit(prov llm.Provider, maxInflight int) llm.Provider {
	if prov == nil || maxInflight <= 0 {
		return prov
	}
	return &limitedProvider{prov: prov, sem: make(chan struct{}, maxInflight)}
}

type limitedProvider struct {
	prov llm.Provider
	sem  chan struct{}
}

func (l *limitedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case l.sem <- struct{}{}:
			defer func() { <-l.sem }()
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		for ev, err := range l.prov.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (l *limitedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case l.sem <- struct{}{}:
		defer func() { <-l.sem }()
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	return l.prov.Complete(ctx, req)
}
