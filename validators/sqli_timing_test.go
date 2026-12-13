package validators

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// blindTimingClient is a deterministic Client for the blind-timing tests: the
// baseline and ordinary probes answer fast with an identical body (so
// CleanReplay is stable and no reaction-based signal fires), while a probe
// whose URL carries a DB-sleep marker answers with a long latency. That models
// a target where the injected sleep actually executes — the blind-SQLi case the
// reaction-based probes (error signature / status / body delta) cannot see.
type blindTimingClient struct {
	baseline  time.Duration
	sleep     time.Duration
	sleepHits int
	calls     int
}

func (f *blindTimingClient) Do(ctx context.Context, req *http.Request) (*Capture, error) {
	f.calls++
	lat := f.baseline
	u := strings.ToUpper(req.URL.String())
	if strings.Contains(u, "SLEEP") || strings.Contains(u, "WAITFOR") {
		lat = f.sleep
		f.sleepHits++
	}
	return &Capture{Status: 200, Body: []byte("ok"), Latency: lat}, nil
}

// TestValidateSQLiConfirmsOnBlindTiming: a sleep payload that makes the target
// answer >= sqliTimingFloor slower than the baseline must CONFIRM (the blind
// injection executed), even though status and body never changed.
func TestValidateSQLiConfirmsOnBlindTiming(t *testing.T) {
	c := &blindTimingClient{baseline: 10 * time.Millisecond, sleep: 3200 * time.Millisecond}
	snap := Snapshot{Method: "GET", URL: "http://x.test/p?id=1", Headers: map[string][]string{}}

	res := ValidateSQLi(context.Background(), c, snap)

	if res.Outcome != Confirmed {
		t.Fatalf("expected Confirmed (blind timing), got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if c.sleepHits == 0 {
		t.Fatalf("no DB-sleep probe was issued")
	}
	found := false
	for _, e := range res.Evidence {
		if strings.Contains(strings.ToLower(e), "timing") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a timing evidence line, got %v", res.Evidence)
	}
}

// TestValidateSQLiBlindTimingAbsentWhenFast: when the sleep payload does NOT
// slow the target down, timing must not confirm — and with a stable identical
// body the verdict falls through to Refuted (no false positive).
func TestValidateSQLiBlindTimingAbsentWhenFast(t *testing.T) {
	c := &blindTimingClient{baseline: 10 * time.Millisecond, sleep: 12 * time.Millisecond}
	snap := Snapshot{Method: "GET", URL: "http://x.test/p?id=1", Headers: map[string][]string{}}

	res := ValidateSQLi(context.Background(), c, snap)

	if res.Outcome == Confirmed {
		t.Fatalf("expected NOT confirmed when the sleep probe stays fast, got %q — evidence: %v", res.Outcome, res.Evidence)
	}
	if res.Outcome != Refuted {
		t.Logf("note: outcome = %q (evidence: %v)", res.Outcome, res.Evidence)
	}
}

// TestValidateSQLiBlindTimingRespectsFloor: a latency delta just under the
// floor must not confirm (guards against noise on a slow target).
func TestValidateSQLiBlindTimingRespectsFloor(t *testing.T) {
	// baseline 10ms, sleep probe 400ms => delta 390ms < sqliTimingFloor (1s) => no confirm.
	c := &blindTimingClient{baseline: 10 * time.Millisecond, sleep: 400 * time.Millisecond}
	snap := Snapshot{Method: "GET", URL: "http://x.test/p?id=1", Headers: map[string][]string{}}

	res := ValidateSQLi(context.Background(), c, snap)

	if res.Outcome == Confirmed {
		t.Fatalf("expected NOT confirmed when delta < floor, got %q — evidence: %v", res.Outcome, res.Evidence)
	}
}
