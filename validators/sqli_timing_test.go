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

// A sleep probe that outlives sqliTimingTimeout (a per-row sleep) while the
// quote probes answered fast proves the delay: confirmed, not refuted.
func TestValidateSQLiBlindTimingTimeoutConfirms(t *testing.T) {
	c := &callCounter{f: func(_ int, r *http.Request) (*Capture, error) {
		u := strings.ToUpper(r.URL.String())
		if strings.Contains(u, "SLEEP") || strings.Contains(u, "WAITFOR") {
			return nil, context.DeadlineExceeded
		}
		return &Capture{Status: 200, Body: []byte("ok"), Latency: 10 * time.Millisecond}, nil
	}}
	res := ValidateSQLi(context.Background(), c, Snapshot{Method: "GET", URL: "http://x.test/p?id=1"})
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed (sleep probe hung past the timeout)", res.Outcome, res.Evidence)
	}
}

// Running out of budget before the timing phase measured anything is not
// evidence of absence: inconclusive.
func TestValidateSQLiBlindTimingBudgetExhaustedIsInconclusive(t *testing.T) {
	old := sqliTotalBudget
	sqliTotalBudget = 200 * time.Millisecond
	t.Cleanup(func() { sqliTotalBudget = old })
	c := &callCounter{f: func(_ int, r *http.Request) (*Capture, error) {
		if r.URL.Query().Get("id") == "1x' OR '1'='1" { // last reaction probe eats the budget
			time.Sleep(300 * time.Millisecond)
		}
		return &Capture{Status: 200, Body: []byte("ok"), Latency: 10 * time.Millisecond}, nil
	}}
	res := ValidateSQLi(context.Background(), c, Snapshot{Method: "GET", URL: "http://x.test/p?id=1"})
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome = %q ev = %v; want inconclusive (timing phase never ran)", res.Outcome, res.Evidence)
	}
}

// The PostgreSQL probe must be valid SQL: "x' AND pg_sleep(3)" is a type
// error (AND needs a boolean, pg_sleep returns void) and never sleeps.
func TestSqliTimingPayloadPostgresConcatenates(t *testing.T) {
	for _, p := range sqliTimingPayloads {
		if strings.Contains(p.payload, "pg_sleep") && !strings.Contains(p.payload, "'||pg_sleep(") {
			t.Fatalf("pg payload %q: want x'||pg_sleep(n)", p.payload)
		}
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
