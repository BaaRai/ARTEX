package llmpool

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestIsConnRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"dial refused", errors.New(`Post "http://host.docker.internal:8080/v1/chat/completions": dial tcp 127.0.0.1:8080: connect: connection refused`), true},
		{"no route", errors.New("dial tcp: no route to host"), true},
		{"network unreachable", errors.New("dial tcp: network is unreachable"), true},
		// A mid-exchange reset is NOT a pre-response dial failure — must not retry.
		{"connection reset", errors.New("dial tcp: connection reset by peer"), false},
		// Anything carrying an HTTP status is a server response, not a dial failure.
		{"503 body mentioning refused", errors.New("openai: status 503: upstream connection refused"), false},
		{"429 rate limit", errors.New("openai: status 429: too many requests"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isConnRefused(tc.err); got != tc.want {
				t.Fatalf("isConnRefused(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestSingleProfileConnRetry: a lone local profile that is briefly unreachable
// gets exactly one short retry, which transparently bridges a just-started or
// momentarily-refusing model server.
func TestSingleProfileConnRetry(t *testing.T) {
	connErr := errors.New(`Post "http://host.docker.internal:8080/v1/chat/completions": dial tcp 127.0.0.1:8080: connect: connection refused`)

	for _, mode := range []string{"stream", "complete"} {
		t.Run(mode+" recovers on the retry", func(t *testing.T) {
			a := &fakeProv{
				name:   "a",
				events: [][]llm.StreamEvent{nil, {{Type: llm.SETextDelta, Text: "recovered"}}},
				errs:   []error{connErr, nil},
			}
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", RankActive, a)}, reg)
			var sleeps []time.Duration
			p.sleep = func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }

			got, err := runPool(p, mode)
			if err != nil || got != "recovered" {
				t.Fatalf("got %q, %v; want recovered, nil", got, err)
			}
			if a.calls != 2 || len(sleeps) != 1 || sleeps[0] != connRetryDelay {
				t.Fatalf("calls=%d sleeps=%v, want 2 calls and one %v retry", a.calls, sleeps, connRetryDelay)
			}
			if st := reg.Get(1); st.Fails != 0 || st.Open() {
				t.Fatalf("state=%+v after recovery, want clean", st)
			}
		})

		t.Run(mode+" gives up after one retry on a sustained outage", func(t *testing.T) {
			a := &fakeProv{
				name:   "a",
				events: [][]llm.StreamEvent{nil, nil},
				errs:   []error{connErr, connErr},
			}
			p := New([]*Member{member(1, "a", RankActive, a)}, NewRegistry(nil, nil))
			var sleeps int
			p.sleep = func(_ context.Context, _ time.Duration) error { sleeps++; return nil }

			_, err := runPool(p, mode)
			if err == nil {
				t.Fatal("want an error once the single profile stays unreachable")
			}
			if a.calls != 2 || sleeps != 1 {
				t.Fatalf("calls=%d sleeps=%d, want 2 calls and exactly 1 retry (no unbounded loop)", a.calls, sleeps)
			}
		})
	}
}

// TestMultiProfileConnRefusedFailsOverNotRetries: with a fallback available, a
// connection refusal fails over to the next profile immediately — the single-
// profile reconnect retry must not fire.
func TestMultiProfileConnRefusedFailsOverNotRetries(t *testing.T) {
	connErr := errors.New("dial tcp 127.0.0.1:8080: connect: connection refused")
	for _, mode := range []string{"stream", "complete"} {
		t.Run(mode, func(t *testing.T) {
			a := &fakeProv{name: "a", events: [][]llm.StreamEvent{nil}, errs: []error{connErr}}
			b := &fakeProv{name: "b", events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "backup"}}}, errs: []error{nil}}
			p := New([]*Member{member(1, "a", RankActive, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))
			var sleeps int
			p.sleep = func(_ context.Context, _ time.Duration) error { sleeps++; return nil }

			got, err := runPool(p, mode)
			if err != nil || got != "backup" {
				t.Fatalf("got %q, %v; want backup, nil", got, err)
			}
			if a.calls != 1 || b.calls != 1 || sleeps != 0 {
				t.Fatalf("a.calls=%d b.calls=%d sleeps=%d, want 1/1/0 (failover, no reconnect retry)", a.calls, b.calls, sleeps)
			}
		})
	}
}

func runPool(p *Pool, mode string) (string, error) {
	if mode == "stream" {
		return drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	}
	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	return msg.Text(), err
}
