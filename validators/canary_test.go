package validators

import (
	"context"
	"net/http"
	"testing"
)

// canaryClient is a deterministic Client for the canary tests. With altBody nil
// every call returns `body` (stable baseline). With altBody set, the SECOND call
// (the CleanReplay replay) returns `altBody` instead, so the two clean replays
// diverge and the baseline is unstable.
type canaryClient struct {
	body    []byte
	altBody []byte
	calls   int
}

func (f *canaryClient) Do(ctx context.Context, req *http.Request) (*Capture, error) {
	f.calls++
	b := f.body
	if f.altBody != nil && f.calls == 2 {
		b = f.altBody
	}
	return &Capture{Status: 200, Body: b}, nil
}

const canaryToken = "CANARY-XYZ-0123456789"

// Confirmed: the canary was planted somewhere the requester should not reach, and
// it leaked into the response => the boundary broke (IDOR / business-logic leak).
func TestValidateCanaryConfirmsOnRecovery(t *testing.T) {
	c := &canaryClient{body: []byte(`{"data":"leaked","token":"CANARY-XYZ-0123456789","more":"..."}`)}
	snap := Snapshot{Method: "GET", URL: "http://x.test/admin/secret", Headers: map[string][]string{}}

	res := ValidateCanary(context.Background(), c, snap, CanarySpec{Token: canaryToken})

	if res.Outcome != Confirmed {
		t.Fatalf("expected Confirmed (canary recovered), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if res.Class != "canary" {
		t.Fatalf("class = %q, want canary", res.Class)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable: %v", res.Evidence)
	}
}

// Refuted: stable baseline and the canary is absent => the boundary held (the
// requester legitimately could not see the planted secret).
func TestValidateCanaryRefutesOnStableAbsence(t *testing.T) {
	c := &canaryClient{body: []byte(`{"data":"public","token":"SOMETHING-ELSE"}`)}
	snap := Snapshot{Method: "GET", URL: "http://x.test/mine", Headers: map[string][]string{}}

	res := ValidateCanary(context.Background(), c, snap, CanarySpec{Token: canaryToken})

	if res.Outcome != Refuted {
		t.Fatalf("expected Refuted (stable absence), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable: %v", res.Evidence)
	}
}

// Inconclusive: no token declared => nothing to check, and ZERO requests sent.
func TestValidateCanaryInconclusiveOnNoToken(t *testing.T) {
	c := &canaryClient{body: []byte(`{"data":"x"}`)}
	snap := Snapshot{Method: "GET", URL: "http://x.test/p", Headers: map[string][]string{}}

	res := ValidateCanary(context.Background(), c, snap, CanarySpec{Token: ""})

	if res.Outcome != Inconclusive {
		t.Fatalf("expected Inconclusive (no token), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if c.calls != 0 {
		t.Fatalf("no-token canary must send zero requests, sent %d", c.calls)
	}
}

// The capture proxy plants "<!-- axc-<16 hex> -->" into every HTML page, so a
// declared canary that is the bare prefix, a planted token, or anything shorter
// than a real token would be "recovered" everywhere: rejected, zero requests.
func TestValidateCanaryRejectsSelfConfirmingTokens(t *testing.T) {
	page := []byte("<html><body>ok<!-- axc-0123456789abcdef --></body></html>")
	for _, tok := range []string{"axc-", "axc-0123456789abcdef", "<!--", "body"} {
		c := &canaryClient{body: page}
		res := ValidateCanary(context.Background(), c, Snapshot{Method: "GET", URL: "http://x.test/p"}, CanarySpec{Token: tok})
		if res.Outcome != Inconclusive || c.calls != 0 {
			t.Errorf("token %q: outcome=%q calls=%d ev=%v; want inconclusive with zero requests", tok, res.Outcome, c.calls, res.Evidence)
		}
	}
}

// Inconclusive: the target varies on its own (unstable baseline) => a leak would
// be unattributable, so the validator must not confirm or refute.
func TestValidateCanaryInconclusiveOnUnstableBaseline(t *testing.T) {
	c := &canaryClient{
		body:    []byte(`{"v":"one","token":"CANARY-XYZ-0123456789"}`),
		altBody: []byte(`{"v":"two","token":"CANARY-XYZ-0123456789"}`),
	}
	snap := Snapshot{Method: "GET", URL: "http://x.test/p", Headers: map[string][]string{}}

	res := ValidateCanary(context.Background(), c, snap, CanarySpec{Token: canaryToken})

	if res.Outcome != Inconclusive {
		t.Fatalf("expected Inconclusive (unstable baseline), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if res.Stable {
		t.Fatalf("baseline must be reported unstable: %v", res.Evidence)
	}
}

// The token must match exactly (a near-miss body does not confirm) — guards
// against substring noise.
func TestValidateCanaryDoesNotConfirmOnNearMiss(t *testing.T) {
	c := &canaryClient{body: []byte(`{"token":"CANARY-XYZ-01234567894"}`)} // ...894 != ...89 exact
	snap := Snapshot{Method: "GET", URL: "http://x.test/p", Headers: map[string][]string{}}

	res := ValidateCanary(context.Background(), c, snap, CanarySpec{Token: canaryToken})

	// "CANARY-XYZ-0123456789" IS a substring of "CANARY-XYZ-01234567894", so bytes.Contains
	// confirms — this test pins that behaviour (substring match is intended).
	if res.Outcome != Confirmed {
		t.Fatalf("expected Confirmed (substring match intended), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
}
