package sandbox

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// TestCapsFingerprint checks the shared renderer that the task-execution and
// panel-dial setup paths (both backends) use for the run caps in the proxy
// recreation fingerprint. Both paths call capsFingerprint with the task's caps,
// so they agree by construction: the kube panel-dial path omitted the caps,
// which made a capped task's dial recompute a different hash and recreate its
// proxy and worker. The key invariant here is that a set cap contributes a
// non-empty, deterministic segment, and an off cap contributes nothing.
func TestCapsFingerprint(t *testing.T) {
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	mut := ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}

	// A set cap must contribute to the fingerprint. Omitting it (the kube-dial
	// bug) yields "", which differs from the exec path and recreates the proxy.
	if got := capsFingerprint(rate, mut); got == "" {
		t.Fatal("a set cap must contribute to the fingerprint, got empty")
	}
	// Deterministic: the two setup paths pass the same caps and must match.
	if capsFingerprint(rate, mut) != capsFingerprint(rate, mut) {
		t.Fatal("capsFingerprint is not deterministic")
	}
	// Off caps contribute nothing, so an uncapped run keeps its old fingerprint.
	if got := capsFingerprint(ratecap.RateCap{}, ratecap.MutationCap{}); got != "" {
		t.Fatalf("off caps must not change the fingerprint, got %q", got)
	}
	// Each cap contributes its own segment, independently.
	if got, want := capsFingerprint(rate, ratecap.MutationCap{}), "|rate="+rate.Fingerprint(); got != want {
		t.Fatalf("rate-only = %q, want %q", got, want)
	}
	if got, want := capsFingerprint(ratecap.RateCap{}, mut), "|mutation="+mut.Fingerprint(); got != want {
		t.Fatalf("mutation-only = %q, want %q", got, want)
	}
}
