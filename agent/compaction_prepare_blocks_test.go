package agent

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type probeCompactionProvider struct {
	llm.Provider
	mu        sync.Mutex
	active    int
	maxActive int
	calls     int
	delay     time.Duration
	failFirst bool
}

func (p *probeCompactionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	if p.failFirst && call == 1 {
		return llm.Message{}, "", llm.Usage{}, errors.New("provider: status 500")
	}
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func probeBlocks(n int) []block {
	out := make([]block, n)
	for i := range out {
		out[i] = block{Members: []int64{int64(100 + i)}}
	}
	return out
}

func TestPrepareBlocksBoundsConcurrency(t *testing.T) {
	p := &probeCompactionProvider{delay: 25 * time.Millisecond}
	c := NewCompactor(p, "test-model")
	blocks := probeBlocks(20)
	g := newColdGraph(nil, nil)
	prepared, err := c.prepareBlocks(context.Background(), nil, g, blocks, nil, map[int64]int{}, map[int64]int{})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared) != len(blocks) {
		t.Fatalf("prepared %d blocks, want %d", len(prepared), len(blocks))
	}
	if p.calls != len(blocks) {
		t.Fatalf("provider calls = %d, want %d", p.calls, len(blocks))
	}
	if p.maxActive > compactionPrepareConcurrency {
		t.Fatalf("max concurrent calls = %d, want <= %d", p.maxActive, compactionPrepareConcurrency)
	}
	if p.maxActive < 2 {
		t.Fatalf("blocks were not prepared concurrently (max active %d)", p.maxActive)
	}
}

// cancellationProbeProvider holds the first call until a sibling has entered
// Complete, then fails, so the test always exercises sibling cancellation.
type cancellationProbeProvider struct {
	llm.Provider
	mu              sync.Mutex
	started         int
	enteredSibling  chan struct{}
	closeSibling    sync.Once
	siblingCanceled chan struct{}
	closeCanceled   sync.Once
	cancelParent    context.CancelFunc
}

func (p *cancellationProbeProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.started++
	n := p.started
	if n == 2 {
		close(p.enteredSibling)
	}
	p.mu.Unlock()
	if n == 1 {
		select {
		case <-p.enteredSibling:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{}, "", llm.Usage{}, errors.New("provider: status 500")
	}
	<-ctx.Done()
	if p.cancelParent != nil {
		p.cancelParent()
	}
	p.closeCanceled.Do(func() { close(p.siblingCanceled) })
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func TestPrepareBlocksStopsOnFirstError(t *testing.T) {
	p := &cancellationProbeProvider{
		enteredSibling:  make(chan struct{}),
		siblingCanceled: make(chan struct{}),
	}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(10), nil, map[int64]int{}, map[int64]int{})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want the first provider failure", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("prepareBlocks took %v; sibling calls were not cancelled", elapsed)
	}
	if ctx.Err() != nil {
		t.Fatalf("parent context expired: %v", ctx.Err())
	}
	select {
	case <-p.siblingCanceled:
	default:
		t.Fatal("a sibling call was not cancelled after the first error")
	}
	if p.started < 2 || p.started > compactionPrepareConcurrency {
		t.Fatalf("started calls = %d, want 2..%d", p.started, compactionPrepareConcurrency)
	}
}

func TestPrepareBlocksHonorsCanceledContext(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithTimeout(t.Context(), -time.Second)
	defer stop()
	for _, tc := range []struct {
		ctx    context.Context
		blocks int
		reason string
	}{
		{canceled, 4, "context_canceled"},
		{expired, 1, "run_budget"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			handler := captureCompactionSlog(t)
			p := &probeCompactionProvider{}
			c := NewCompactor(p, "test-model")
			_, err := c.prepareBlocks(tc.ctx, nil, newColdGraph(nil, nil), probeBlocks(tc.blocks), nil, nil, nil)
			if !errors.Is(err, tc.ctx.Err()) || p.calls != 0 {
				t.Fatalf("err = %v, calls = %d, want %v before any call", err, p.calls, tc.ctx.Err())
			}
			records := handler.snapshot()
			if len(records) != 1 || records[0].Message != "[compaction] batch aborted" {
				t.Fatalf("want exactly one batch abort, got %v", records)
			}
			a := recordAttrs(records[0])
			if a["reason"] != tc.reason || a["blocks"] != int64(tc.blocks) || a["prepared"] != int64(0) || a["err"] != tc.ctx.Err() {
				t.Fatalf("unexpected batch abort: %v", a)
			}
		})
	}
}

// A stale pre-upgrade digest can overlap several replacement blocks. A batch
// must prepare those blocks concurrently: sequential preparation can outlast
// the run budget, abort before replaceBatch, and retry forever.
type barrierCompactionProvider struct {
	llm.Provider
	state     *majorFakeState
	mu        sync.Mutex
	active    int
	maxActive int
	ready     chan struct{}
	once      sync.Once
}

func (p *barrierCompactionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.state.record("compress")
	p.mu.Lock()
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	if p.active >= 2 {
		p.once.Do(func() { close(p.ready) })
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	select {
	case <-p.ready:
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Consolidated summary.")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func TestMajorCompactionPreparesMultiBlockBatchConcurrently(t *testing.T) {
	// crossed puts both replacement blocks behind the same pair of stale
	// digests, producing one atomic batch with two blocks.
	state := &majorFakeState{twoBlocks: true, crossed: true}
	raw := sql.OpenDB(majorFakeConnector{state: state})
	raw.SetMaxOpenConns(1)
	defer raw.Close()
	ts := (&db.DB{DB: raw}).Exploration(1)
	prov := &barrierCompactionProvider{state: state, ready: make(chan struct{})}
	c := NewCompactor(prov, "test-model")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if !c.major(ctx, ts) {
		t.Fatal("major did not commit the multi-block batch; preparation was not concurrent")
	}
	if prov.maxActive < 2 {
		t.Fatalf("max concurrent compressions = %d, want >= 2", prov.maxActive)
	}
	events, _ := state.snapshot()
	commits, inserts := 0, 0
	for _, e := range events {
		switch e {
		case "commit":
			commits++
		case "insert-digest":
			inserts++
		}
	}
	if commits != 1 || inserts != 2 {
		t.Fatalf("commits=%d inserts=%d events=%v, want one committed batch of two digests", commits, inserts, events)
	}
}

func captureCompactionSlog(t *testing.T) *recordCaptureHandler {
	t.Helper()
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return handler
}

func recordAttrs(r slog.Record) map[string]any {
	out := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		switch a.Value.Kind() {
		case slog.KindInt64:
			out[a.Key] = a.Value.Int64()
		case slog.KindString:
			out[a.Key] = a.Value.String()
		default:
			out[a.Key] = a.Value.Any()
		}
		return true
	})
	return out
}

func TestPrepareBlocksLogsBatchAbortOnRunBudget(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &probeCompactionProvider{delay: time.Second}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(4), nil, map[int64]int{}, map[int64]int{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	var aborted, compressFailed int
	for _, rec := range handler.snapshot() {
		switch rec.Message {
		case "[compaction] batch aborted":
			aborted++
			attrs := recordAttrs(rec)
			if attrs["reason"] != "run_budget" || attrs["blocks"] != int64(4) || attrs["prepared"] != int64(0) || attrs["exp"] != int64(0) {
				t.Fatalf("batch aborted attrs = %v, want reason=run_budget blocks=4 prepared=0 exp=0", attrs)
			}
		case "[compaction] compress failed":
			compressFailed++
		}
	}
	if aborted != 1 {
		t.Fatalf("batch aborted records = %d, want 1 (records=%d)", aborted, len(handler.snapshot()))
	}
	if compressFailed != 0 {
		t.Fatalf("compress failed records = %d, want 0 for a run-budget cancellation", compressFailed)
	}
}

func TestPrepareBlocksLogsBatchAbortOnBlockError(t *testing.T) {
	handler := captureCompactionSlog(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	p := &cancellationProbeProvider{
		enteredSibling:  make(chan struct{}),
		siblingCanceled: make(chan struct{}),
		cancelParent:    cancel, // sibling cleanup must not overwrite the first failure
	}
	c := NewCompactor(p, "test-model")
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(10), nil, map[int64]int{}, map[int64]int{})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want the first provider failure", err)
	}
	var aborted, compressFailed int
	for _, rec := range handler.snapshot() {
		switch rec.Message {
		case "[compaction] batch aborted":
			aborted++
			attrs := recordAttrs(rec)
			if attrs["reason"] != "block_error" || attrs["err"] != err || attrs["blocks"] != int64(10) || attrs["prepared"] != int64(0) {
				t.Fatalf("batch aborted attrs = %v, want reason=block_error blocks=10 prepared=0", attrs)
			}
		case "[compaction] compress failed":
			compressFailed++
		}
	}
	if aborted != 1 {
		t.Fatalf("batch aborted records = %d, want 1", aborted)
	}
	if compressFailed != 1 {
		t.Fatalf("compress failed records = %d, want 1 for the failing block", compressFailed)
	}
}

func TestPrepareBlocksLogsSingleBlockRunBudgetAbort(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &probeCompactionProvider{delay: time.Second}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(1), nil, map[int64]int{}, map[int64]int{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	var aborted int
	for _, rec := range handler.snapshot() {
		if rec.Message == "[compaction] batch aborted" {
			aborted++
			attrs := recordAttrs(rec)
			if attrs["reason"] != "run_budget" || attrs["blocks"] != int64(1) || attrs["prepared"] != int64(0) {
				t.Fatalf("single block batch aborted attrs = %v", attrs)
			}
		}
	}
	if aborted != 1 {
		t.Fatalf("batch aborted records = %d, want 1", aborted)
	}
}

// partialSuccessProvider succeeds for the first succeed calls and blocks the
// rest until the context is canceled, so tests can exercise an abort with a
// nonzero prepared count and a caller cancellation.
type partialSuccessProvider struct {
	llm.Provider
	mu           sync.Mutex
	calls        int
	successCount int
	succeed      int
	allSucceeded chan struct{}
	readyOnce    sync.Once
}

func (p *partialSuccessProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.mu.Unlock()
	if call <= p.succeed {
		p.mu.Lock()
		p.successCount++
		done := p.successCount == p.succeed
		p.mu.Unlock()
		if done && p.allSucceeded != nil {
			p.readyOnce.Do(func() { close(p.allSucceeded) })
		}
		msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
		return msg, "end_turn", llm.Usage{}, nil
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func TestPrepareBlocksLogsPartialSuccessCancellation(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &partialSuccessProvider{succeed: 2, allSucceeded: make(chan struct{})}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(6), nil, map[int64]int{}, map[int64]int{})
		done <- err
	}()
	select {
	case <-p.allSucceeded:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for two blocks to succeed")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	var aborted int
	for _, rec := range handler.snapshot() {
		if rec.Message != "[compaction] batch aborted" {
			continue
		}
		aborted++
		attrs := recordAttrs(rec)
		if attrs["reason"] != "context_canceled" || attrs["blocks"] != int64(6) || attrs["prepared"] != int64(2) {
			t.Fatalf("batch aborted attrs = %v, want reason=context_canceled blocks=6 prepared=2", attrs)
		}
	}
	if aborted != 1 {
		t.Fatalf("batch aborted records = %d, want 1", aborted)
	}
}

func TestPrepareBlocksLogsSingleBlockErrorAndSuccessAfterCancel(t *testing.T) {
	t.Run("provider error", func(t *testing.T) {
		handler := captureCompactionSlog(t)
		p := &probeCompactionProvider{failFirst: true}
		c := NewCompactor(p, "test-model")
		_, err := c.prepareBlocks(context.Background(), nil, newColdGraph(nil, nil), probeBlocks(1), nil, map[int64]int{}, map[int64]int{})
		if err == nil || !strings.Contains(err.Error(), "status 500") {
			t.Fatalf("err = %v, want provider 500", err)
		}
		var aborted, compressFailed int
		for _, rec := range handler.snapshot() {
			switch rec.Message {
			case "[compaction] batch aborted":
				aborted++
				attrs := recordAttrs(rec)
				if attrs["reason"] != "block_error" || attrs["blocks"] != int64(1) || attrs["prepared"] != int64(0) {
					t.Fatalf("single block error attrs = %v", attrs)
				}
			case "[compaction] compress failed":
				compressFailed++
			}
		}
		if aborted != 1 || compressFailed != 1 {
			t.Fatalf("aborted=%d compressFailed=%d, want 1 and 1", aborted, compressFailed)
		}
	})

	t.Run("success after cancellation", func(t *testing.T) {
		handler := captureCompactionSlog(t)
		ctx, cancel := context.WithCancel(context.Background())
		p := &cancelThenSucceedProvider{cancel: cancel}
		c := NewCompactor(p, "test-model")
		_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(1), nil, map[int64]int{}, map[int64]int{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		var aborted int
		for _, rec := range handler.snapshot() {
			if rec.Message != "[compaction] batch aborted" {
				continue
			}
			aborted++
			attrs := recordAttrs(rec)
			if attrs["reason"] != "context_canceled" || attrs["blocks"] != int64(1) || attrs["prepared"] != int64(1) {
				t.Fatalf("single block cancel attrs = %v", attrs)
			}
		}
		if aborted != 1 {
			t.Fatalf("batch aborted records = %d, want 1", aborted)
		}
	})
}

type cancelThenSucceedProvider struct {
	llm.Provider
	cancel context.CancelFunc
}

func (p *cancelThenSucceedProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.cancel()
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}
