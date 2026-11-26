package server

import (
	"context"
	"errors"
	"sync"
	"time"
)

// errBudgetFlightPanic is returned to the callers of a shared call whose function panicked.
var errBudgetFlightPanic = errors.New("budget: shared read panicked")

// budgetFlight runs one call at a time per key and hands its result to every caller that asked for
// the same key meanwhile (a small singleflight). The call runs on its own context: it is cancelled
// when the last waiting caller goes away, not when the first one does, so one impatient request
// cannot fail the others, and a read nobody waits for stops.
type budgetFlight[T any] struct {
	mu    sync.Mutex
	calls map[string]*budgetCall[T]
}

type budgetCall[T any] struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int // guarded by budgetFlight.mu
	val     T   // written before done is closed
	err     error
}

// do returns the result of fn for key, joining a call already running for it. fn must honour its
// context. It returns ctx.Err() when ctx ends first.
func (f *budgetFlight[T]) do(ctx context.Context, key string, fn func(context.Context) T) (T, error) {
	f.mu.Lock()
	c := f.calls[key]
	if c == nil {
		cctx, cancel := context.WithCancel(context.Background())
		c = &budgetCall[T]{done: make(chan struct{}), cancel: cancel}
		if f.calls == nil {
			f.calls = map[string]*budgetCall[T]{}
		}
		f.calls[key] = c
		go f.run(cctx, key, c, fn)
	}
	c.waiters++
	f.mu.Unlock()

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		f.mu.Lock()
		c.waiters--
		last := c.waiters == 0
		if last && f.calls[key] == c {
			delete(f.calls, key) // a new caller starts a fresh call instead of joining a cancelled one
		}
		f.mu.Unlock()
		if last {
			c.cancel()
		}
		var zero T
		return zero, context.Cause(ctx)
	}
}

func (f *budgetFlight[T]) run(ctx context.Context, key string, c *budgetCall[T], fn func(context.Context) T) {
	defer func() {
		if r := recover(); r != nil {
			c.err = errBudgetFlightPanic
		}
		f.mu.Lock()
		if f.calls[key] == c {
			delete(f.calls, key)
		}
		f.mu.Unlock()
		close(c.done)
		c.cancel()
	}()
	c.val = fn(ctx)
}

// Short-lived caches in front of the database reads of the budget API.
var (
	// budgetSnapshotTTL is how long the one-shot snapshot of a task without a ledger is reused.
	budgetSnapshotTTL = 3 * time.Second
	// budgetPriceTTL is the least time between two reads of the profile prices by one engine.
	budgetPriceTTL = 10 * time.Second
)

// budgetSnapshotCacheMax bounds the one-shot snapshot cache.
const budgetSnapshotCacheMax = 64

// budgetSnapshotCache keeps recent one-shot entries by task id. It is bounded and each item expires,
// so no request can make it grow without limit; it holds finished entries only.
type budgetSnapshotCache struct {
	mu    sync.Mutex
	items map[string]budgetCachedEntry
}

type budgetCachedEntry struct {
	ent *budgetEntry
	at  time.Time
}

func (c *budgetSnapshotCache) get(taskID string) *budgetEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[taskID]
	if !ok {
		return nil
	}
	if time.Since(it.at) >= budgetSnapshotTTL {
		delete(c.items, taskID)
		return nil
	}
	return it.ent
}

func (c *budgetSnapshotCache) put(taskID string, ent *budgetEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = map[string]budgetCachedEntry{}
	}
	if _, ok := c.items[taskID]; !ok && len(c.items) >= budgetSnapshotCacheMax {
		oldest, oldestAt := "", time.Time{}
		for id, it := range c.items {
			if time.Since(it.at) >= budgetSnapshotTTL {
				delete(c.items, id)
			} else if oldest == "" || it.at.Before(oldestAt) {
				oldest, oldestAt = id, it.at
			}
		}
		if len(c.items) >= budgetSnapshotCacheMax {
			delete(c.items, oldest)
		}
	}
	c.items[taskID] = budgetCachedEntry{ent: ent, at: time.Now()}
}

func (c *budgetSnapshotCache) drop(taskID string) {
	c.mu.Lock()
	delete(c.items, taskID)
	c.mu.Unlock()
}
