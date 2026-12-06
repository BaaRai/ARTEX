package llmpool

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// Onda 3.2 AC (spec §4 onda 3.2): the cooldown/backoff machinery is REUSED, not
// rebuilt — a GENERIC Claude-gateway 429 (rate limit; the quota-message remap
// to 402 lives one layer below in agent/provider.go's quotaAwareTransport) must
// (1) fail over to the next member before the first emitted event, (2) count as
// a TRANSIENT failure toward the soft trip, and (3) recover once OpenUntil
// expires so the rate-limited member rejoins the rotation.

func TestGeneric429FailsOverBeforeFirstEvent(t *testing.T) {
	a := failProv("a", 429) // "anthropic: status 429: nope" — non-quota body
	b := okProv("b", "hello")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected failover on generic 429, got %v", err)
	}
	if got != "hello" {
		t.Fatalf("text = %q, want %q", got, "hello")
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls, b.calls)
	}
}

func TestGeneric429SoftTripsAndRecoversAfterCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 150*time.Millisecond) // low threshold + tiny cooldown for the test
	a := failProv("a", 429)
	b := okProv("b", "x")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	// Streams 1–2: transient failures #1 and #2 on a; #2 must soft-trip.
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("stream 1: %v", err)
	}
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("stream 2: %v", err)
	}
	if !reg.IsOpen(1) {
		st := reg.Get(1)
		t.Fatalf("two generic 429s should have soft-tripped the breaker, state=%+v", st)
	}

	// While open: member a is skipped entirely by the ordering.
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("stream 3: %v", err)
	}
	if a.calls != 2 {
		t.Fatalf("open-breaker member was called again: a=%d, want 2", a.calls)
	}

	// Recovery once the cooldown window expires: a rejoins the rotation.
	time.Sleep(220 * time.Millisecond)
	if reg.IsOpen(1) {
		t.Fatal("breaker should recover after OpenUntil expires")
	}
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("stream 4: %v", err)
	}
	if a.calls != 3 {
		t.Fatalf("recovered member was not retried: a=%d, want 3", a.calls)
	}
}
