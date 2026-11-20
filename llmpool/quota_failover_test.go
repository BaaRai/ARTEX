package llmpool

import (
	"context"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// quota400 builds a provider that fails before any event with the shape some
// providers use for an exhausted balance: HTTP 400 (not 402) carrying the
// balance message in the body.
func quota400(name, msg string) *fakeProv {
	return &fakeProv{name: name, errs: []error{fmt.Errorf(`anthropic: status 400: {"type":"error","error":{"type":"request_invalid","message":"%s"}}`, msg)}}
}

// A 400 whose body reports an exhausted balance means this key is dead, not that
// the request is malformed — another key can serve the same request, so the pool
// must fail over instead of surfacing the error.
func TestFailoverOnQuotaExhausted400(t *testing.T) {
	a := quota400("a", "credit balance is too low")
	b := okProv("b", "hello")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected failover to succeed, got %v", err)
	}
	if got != "hello" {
		t.Fatalf("text = %q, want %q", got, "hello")
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls, b.calls)
	}
}

// An exhausted account keeps failing deterministically: the first 400-quota must
// open the breaker, so the next request skips the profile entirely.
func TestQuotaExhaustedTripsBreakerImmediately(t *testing.T) {
	a := quota400("a", "credit balance is too low")
	b := okProv("b", "x")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, _ = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !reg.IsOpen(1) {
		t.Fatal("quota-exhausted 400 should have tripped the breaker on the first failure")
	}
	_, _ = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if a.calls != 1 {
		t.Fatalf("tripped profile was called again: calls=%d, want 1", a.calls)
	}
	if b.calls != 2 {
		t.Fatalf("fallback calls=%d, want 2", b.calls)
	}
}

// The non-streaming path must behave the same way.
func TestCompleteFailsOverOnQuota400(t *testing.T) {
	a := quota400("a", "credit balance is too low")
	b := okProv("b", "hi")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("expected failover to succeed, got %v", err)
	}
	if msg.Text() == "" {
		t.Fatalf("expected text from member b, got %+v", msg.Content)
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls, b.calls)
	}
}

// Regression guard: a plain 400 WITHOUT a quota message is a malformed /
// over-long request that fails identically everywhere — no failover, no
// failure recorded.
func TestPlain400DoesNotFailover(t *testing.T) {
	a := failProv("a", 400) // "status 400: nope"
	b := okProv("b", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil {
		t.Fatal("a plain 400 must surface as-is, not fail over")
	}
	if b.calls != 0 {
		t.Fatalf("member b was called on a plain 400: calls=%d, want 0", b.calls)
	}
	if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
		t.Fatalf("plain 400 left failure state: %+v, want clean", st)
	}
}
