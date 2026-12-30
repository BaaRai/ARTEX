package traffic

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// TestRunEnforcerRateMutationSplit checks the split the recorder relies on: the
// rate cap (enforceRate) runs at Requestheaders, and the mutation cap
// (enforceMutation) runs later, in the Request hook, on the verb that will be
// forwarded. enforceRate must never count a mutation, and enforceMutation must
// judge the method it is given, so a set_method rewrite that turns a safe verb
// into a mutating one is caught on the forwarded verb.
func TestRunEnforcerRateMutationSplit(t *testing.T) {
	e := &runEnforcer{mut: ratecap.NewMutationGuard(ratecap.MutationCap{Window: time.Minute, Max: 1, Pause: time.Minute}, frozenClock())}
	u := mustURL(t, "https://example.com/x")

	// enforceRate with no rate limiter is a no-op and never touches the mutation
	// budget: many calls, no refusal, no mutation counted.
	for i := 0; i < 5; i++ {
		if resp := e.enforceRate(context.Background(), u); resp != nil {
			t.Fatalf("enforceRate should be a no-op without a rate cap, got %d", resp.StatusCode)
		}
	}

	// A GET is never a mutation, whatever a pre-rewrite verb was.
	if resp := e.enforceMutation("GET", u); resp != nil {
		t.Fatal("GET should not be held by the mutation cap")
	}

	// The forwarded verb is what the mutation cap judges. A PUT (for example from
	// a set_method rewrite) counts; past Max=1 the endpoint pauses.
	if resp := e.enforceMutation("PUT", u); resp != nil {
		t.Fatalf("first PUT should pass, got %d", resp.StatusCode)
	}
	if resp := e.enforceMutation("PUT", u); resp == nil || resp.StatusCode != 429 {
		t.Fatalf("second PUT should be paused with 429, got %v", resp)
	}
}
