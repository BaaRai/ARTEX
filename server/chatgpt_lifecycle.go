package server

import (
	"context"
	"errors"
	"iter"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

var errChatGPTSignedOut = errors.New("ChatGPT account is signed out")

// chatGPTLifecycle is process-local. Deployments sharing OAuth sessions across
// multiple servers are unsupported: each server must stop its own requests.
type chatGPTLifecycle struct {
	mu       sync.Mutex
	accounts map[int64]*chatGPTLifecycleAccount
}
type chatGPTLifecycleAccount struct {
	closed bool
	active map[*chatGPTOperation]struct{}
}
type chatGPTOperation struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (l *chatGPTLifecycle) account(id int64) *chatGPTLifecycleAccount {
	if l.accounts == nil {
		l.accounts = make(map[int64]*chatGPTLifecycleAccount)
	}
	a := l.accounts[id]
	if a == nil {
		a = &chatGPTLifecycleAccount{active: make(map[*chatGPTOperation]struct{})}
		l.accounts[id] = a
	}
	return a
}
func (l *chatGPTLifecycle) begin(ctx context.Context, id int64) (context.Context, func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.account(id)
	if a.closed {
		return nil, nil, errChatGPTSignedOut
	}
	ctx, cancel := context.WithCancel(ctx)
	op := &chatGPTOperation{cancel: cancel, done: make(chan struct{})}
	a.active[op] = struct{}{}
	var once sync.Once
	return ctx, func() { once.Do(func() { cancel(); l.mu.Lock(); delete(a.active, op); close(op.done); l.mu.Unlock() }) }, nil
}
func (l *chatGPTLifecycle) closeAndWait(ctx context.Context, id int64) error {
	l.mu.Lock()
	a := l.account(id)
	a.closed = true
	ops := make([]*chatGPTOperation, 0, len(a.active))
	for op := range a.active {
		ops = append(ops, op)
		op.cancel()
	}
	l.mu.Unlock()
	for _, op := range ops {
		select {
		case <-op.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (l *chatGPTLifecycle) reopen(id int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.account(id).closed = false
}

type chatGPTLifecycleProvider struct {
	lifecycle *chatGPTLifecycle
	accountID int64
	provider  llm.Provider
}

func (p *chatGPTLifecycleProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx, done, err := p.lifecycle.begin(ctx, p.accountID)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer done()
	return p.provider.Complete(ctx, req)
}
func (p *chatGPTLifecycleProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		ctx, done, err := p.lifecycle.begin(ctx, p.accountID)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer done()
		p.provider.Stream(ctx, req)(yield)
	}
}
