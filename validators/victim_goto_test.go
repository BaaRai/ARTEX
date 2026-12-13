package validators

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// victimClient is a deterministic Client double for the victim-goto tests. It
// simulates the browser-backed Client: a URL carrying the marker token (the
// injected payload) returns the effect token "1" when fireMarker is set (the
// onerror fired => the payload executed); the plain URL (the CleanReplay baseline
// + the attribution baseline) returns "undefined". fireBaseline models the confound
// where the page's own script already sets the effect. altBody, when set, overrides
// the second call so the CleanReplay diverges (unstable baseline).
type victimClient struct {
	fireMarker   bool
	fireBaseline bool
	altBody      []byte
	calls        int
}

func (v *victimClient) Do(ctx context.Context, req *http.Request) (*Capture, error) {
	v.calls++
	isMarker := strings.Contains(req.URL.String(), "onerror")
	body := "undefined"
	switch {
	case isMarker && v.fireMarker:
		body = "1"
	case !isMarker && v.fireBaseline:
		body = "1"
	}
	b := []byte(body)
	if v.altBody != nil && v.calls == 2 {
		b = v.altBody
	}
	return &Capture{Status: 200, Body: b}, nil
}

// Confirmed: the marker's onerror fires in the browser (the effect variable is set
// after a probe) => the payload actually executed, not just reflected.
func TestValidateVictimGotoConfirmsOnExecution(t *testing.T) {
	c := &victimClient{fireMarker: true}
	snap := getSnapshot("http://x.test/search?q=hello") // q is injectable

	res := ValidateVictimGoto(context.Background(), c, snap)

	if res.Outcome != Confirmed {
		t.Fatalf("expected Confirmed (payload executed in browser), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if res.Class != "xss" {
		t.Fatalf("class = %q, want xss (the victim-goto is an xss-class stage)", res.Class)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable: %v", res.Evidence)
	}
}

// Refuted: every probe settled, the baseline was stable, and the effect never
// appeared => CSP / output encoding killed the vector (a definitive negative).
func TestValidateVictimGotoRefutesWhenPayloadNeverExecutes(t *testing.T) {
	c := &victimClient{fireMarker: false}
	snap := getSnapshot("http://x.test/search?q=hello")

	res := ValidateVictimGoto(context.Background(), c, snap)

	if res.Outcome != Refuted {
		t.Fatalf("expected Refuted (stable, effect never fired), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be reported stable: %v", res.Evidence)
	}
}

// Inconclusive: the target varies on its own (unstable baseline) => the effect
// would be unattributable, so neither confirm nor refute.
func TestValidateVictimGotoInconclusiveOnUnstableBaseline(t *testing.T) {
	c := &victimClient{fireMarker: true, altBody: []byte("different")}
	snap := getSnapshot("http://x.test/search?q=hello")

	res := ValidateVictimGoto(context.Background(), c, snap)

	if res.Outcome != Inconclusive {
		t.Fatalf("expected Inconclusive (unstable baseline), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if res.Stable {
		t.Fatalf("baseline must be reported unstable: %v", res.Evidence)
	}
}

// Inconclusive (attribution): the page's own script already sets the effect, so a
// probe's effect cannot be attributed to the injected payload.
func TestValidateVictimGotoInconclusiveOnBaselineConfound(t *testing.T) {
	c := &victimClient{fireMarker: true, fireBaseline: true}
	snap := getSnapshot("http://x.test/search?q=hello")

	res := ValidateVictimGoto(context.Background(), c, snap)

	if res.Outcome != Inconclusive {
		t.Fatalf("expected Inconclusive (baseline already fires the effect), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if !strings.Contains(strings.Join(res.Evidence, " "), "unattributable") {
		t.Fatalf("evidence should attribute the confound: %v", res.Evidence)
	}
}

// Inconclusive: nothing injectable (no query param, no form field) => no probes.
func TestValidateVictimGotoInconclusiveWithoutInjectableField(t *testing.T) {
	c := &victimClient{fireMarker: true}
	snap := getSnapshot("http://x.test/static") // no query, no body => no probe

	res := ValidateVictimGoto(context.Background(), c, snap)

	if res.Outcome != Inconclusive {
		t.Fatalf("expected Inconclusive (no injectable field), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if !strings.Contains(strings.Join(res.Evidence, " "), "no query/form field") {
		t.Fatalf("evidence should say no injectable field: %v", res.Evidence)
	}
}
