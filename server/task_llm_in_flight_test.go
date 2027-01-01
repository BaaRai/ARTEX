package server

import (
	"context"
	"errors"
	"iter"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

var (
	errInFlightBudget = errors.New(`openai: status 402: {"error":{"code":402,"metadata":{"reason":"in_flight_budget_exhausted","headers":{"Retry-After":"120"}}}}`)
	errNoCredit       = errors.New(`openai: status 402: {"error":{"message":"Insufficient credits","code":402}}`)
)

// refusingProvider fails its first calls with err, then answers.
type refusingProvider struct {
	llm.Provider
	err      error
	refusals int
	calls    int
}

func (p *refusingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if p.calls <= p.refusals {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		_ = yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) &&
			yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func (p *refusingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func TestInFlightBudgetRefusalWaitsOnLastProfile(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		refusals  int
		onlyReady bool
		cancelAt  time.Duration
		calls     int
		waited    time.Duration
		exhausted int
		reported  int // attempts that reach the breaker
		ok        bool
	}{
		{name: "clears after one wait", err: errInFlightBudget, refusals: 1, onlyReady: true, calls: 2, waited: 2 * time.Minute, reported: 1, ok: true},
		{name: "never clears", err: errInFlightBudget, refusals: 99, onlyReady: true, calls: 4, waited: 6 * time.Minute, exhausted: 1, reported: 1},
		{name: "another profile is ready", err: errInFlightBudget, refusals: 99, calls: 1, exhausted: 1, reported: 1},
		{name: "no credit left", err: errNoCredit, refusals: 99, onlyReady: true, calls: 1, exhausted: 1, reported: 1},
		{name: "cancelled while waiting", err: errInFlightBudget, refusals: 99, onlyReady: true, cancelAt: time.Minute, calls: 1, waited: time.Minute},
	}
	modes := map[string]func(context.Context, taskLLMStreamHooks) error{
		"stream": func(ctx context.Context, hooks taskLLMStreamHooks) error {
			_, err := collectTaskLLMStream(streamTaskLLM(ctx, "1", llm.CompletionRequest{}, hooks))
			return err
		},
		"complete": func(ctx context.Context, hooks taskLLMStreamHooks) error {
			_, _, _, err := completeTaskLLM(ctx, "1", llm.CompletionRequest{}, hooks)
			return err
		},
	}
	for mode, call := range modes {
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					resetLLMFailStreaksForTest()
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if tc.cancelAt > 0 {
						time.AfterFunc(tc.cancelAt, cancel)
					}
					prov := &refusingProvider{err: tc.err, refusals: tc.refusals}
					exhausted, reported := 0, 0
					start := time.Now()
					err := call(ctx, taskLLMStreamHooks{
						current: func(context.Context) (taskLLMSelection, error) {
							return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, healthProfileID: 7, provider: prov, onlyReady: tc.onlyReady}, nil
						},
						exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
							exhausted++
							return db.TaskLLMTransition{ChainExhausted: true}, nil
						},
						recordHealth: func(context.Context, int64, bool, bool, error) { reported++ },
					})
					if (err == nil) != tc.ok {
						t.Fatalf("err = %v, want ok=%v", err, tc.ok)
					}
					if tc.cancelAt > 0 && !errors.Is(err, context.Canceled) {
						t.Fatalf("err = %v, want context.Canceled", err)
					}
					if waited := time.Since(start); waited != tc.waited {
						t.Errorf("waited %v, want %v", waited, tc.waited)
					}
					if prov.calls != tc.calls || exhausted != tc.exhausted || reported != tc.reported {
						t.Errorf("calls=%d exhausted=%d reported=%d, want %d, %d, %d",
							prov.calls, exhausted, reported, tc.calls, tc.exhausted, tc.reported)
					}
				})
			})
		}
	}
}
