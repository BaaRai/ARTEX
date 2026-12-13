package llmpool

import (
	"context"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// gateProv holds every stream open until release is closed, so a test can see
// exactly how many requests the pool lets run at once.
type gateProv struct {
	entered chan struct{}
	release chan struct{}
	cur     atomic.Int32
	max     atomic.Int32
}

func (g *gateProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		n := g.cur.Add(1)
		for {
			m := g.max.Load()
			if n <= m || g.max.CompareAndSwap(m, n) {
				break
			}
		}
		g.entered <- struct{}{}
		select {
		case <-g.release:
		case <-ctx.Done():
			g.cur.Add(-1)
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		g.cur.Add(-1)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (g *gateProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range g.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// With a limit of one, a second request waits instead of opening a second
// stream, and its own context can end that wait. This is the twenty-agents-on-
// a-slow-model case: a per-minute rate limit never catches it.
func TestPoolCapsInflight(t *testing.T) {
	g := &gateProv{entered: make(chan struct{}, 8), release: make(chan struct{})}
	p := New([]*Member{{ID: 1, Name: "p", Model: "m", Prov: g}}, nil)
	p.SetMaxInflight(1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range p.Stream(context.Background(), llm.CompletionRequest{}) {
		}
	}()
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request never reached the provider")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued request err = %v, want context deadline exceeded", err)
	}
	select {
	case <-g.entered:
		t.Fatal("second request reached the provider while the pool was at its limit")
	default:
	}

	close(g.release)
	<-done

	// The slot is free again: the next request proceeds.
	for range p.Stream(context.Background(), llm.CompletionRequest{}) {
	}
	if got := g.max.Load(); got != 1 {
		t.Fatalf("max concurrent streams = %d, want 1", got)
	}
}

// SetMaxInflight(0) must restore the previous unlimited behavior.
func TestPoolInflightUnlimitedByDefault(t *testing.T) {
	g := &gateProv{entered: make(chan struct{}, 8), release: make(chan struct{})}
	p := New([]*Member{{ID: 1, Name: "p", Model: "m", Prov: g}}, nil)

	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range p.Stream(context.Background(), llm.CompletionRequest{}) {
			}
		}()
	}
	for range 2 {
		select {
		case <-g.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("second request blocked although the pool is unlimited")
		}
	}
	close(g.release)
	for range 2 {
		<-done
	}
}

// Limit must cap a bare provider, which is the path taken when there is no
// failover chain to build.
func TestLimitCapsBareProvider(t *testing.T) {
	g := &gateProv{entered: make(chan struct{}, 8), release: make(chan struct{})}
	p := Limit(g, 1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range p.Stream(context.Background(), llm.CompletionRequest{}) {
		}
	}()
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request never reached the provider")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued request err = %v, want context deadline exceeded", err)
	}

	close(g.release)
	<-done
	if got := g.max.Load(); got != 1 {
		t.Fatalf("max concurrent streams = %d, want 1", got)
	}
}

// A non-positive limit must leave the provider untouched, so the default
// install keeps its previous behavior.
func TestLimitZeroIsIdentity(t *testing.T) {
	g := &gateProv{}
	if got := Limit(g, 0); got != llm.Provider(g) {
		t.Fatal("Limit(prov, 0) must return the provider unchanged")
	}
}
