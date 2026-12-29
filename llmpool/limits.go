package llmpool

import (
	"context"
	"iter"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// ProfileLimits caps concurrent calls per saved profile. Keep one per server,
// outside the provider cache, so replacing a client cannot double its allowance.
// The zero value allows two calls per profile.
type ProfileLimits struct {
	max   int
	slots sync.Map // profile ID -> chan struct{}
}

// NewProfileLimits accepts a fixed ceiling of 1–64 calls per profile.
// Out-of-range values use the same conservative default as the zero value.
func NewProfileLimits(maxInFlight int) ProfileLimits {
	return ProfileLimits{max: maxInFlight}
}

// Wrap shares a single allowance across streams and non-streaming calls, even
// when different clients for the same profile are still in use.
func (l *ProfileLimits) Wrap(id int64, inner llm.Provider) llm.Provider {
	n := l.max
	if n < 1 || n > 64 {
		n = 2
	}
	slots, _ := l.slots.LoadOrStore(id, make(chan struct{}, n))
	return &limitedProvider{inner: inner, slots: slots.(chan struct{})}
}

type limitedProvider struct {
	inner llm.Provider
	slots chan struct{}
}

func (p *limitedProvider) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.slots <- struct{}{}:
		// Both cases may be ready when the caller cancels.
		if err := ctx.Err(); err != nil {
			p.release()
			return err
		}
		return nil
	}
}

func (p *limitedProvider) release() { <-p.slots }

func (p *limitedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.acquire(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer p.release()
	return p.inner.Complete(ctx, req)
}

func (p *limitedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		// An unused iterator must not reserve capacity or start a provider call.
		if err := p.acquire(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer p.release()
		p.inner.Stream(ctx, req)(yield)
	}
}
