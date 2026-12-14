package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/validators"
)

// Onda 7 T2 gate pin (builder-check decision #1): RunDeterministicPrecheck
// relaxes the onda-2.4 "non-idempotent replay skipped" rule ONLY for the money
// class — double-spend/rounding confirmations inherently need a mutating
// binding to reach the probe. Every other class keeps the pinned semantics.

func precheckOnda7Capture(t *testing.T, vulnclass, method string) validators.ProbeResult {
	t.Helper()
	var got validators.ProbeResult
	f := &db.DBFinding{VulnClass: vulnclass}
	// Port 9 (discard): the probe runs and fails its replay inconclusively —
	// what matters here is WHICH branch recorded the verdict, not the outcome.
	snap := validators.Snapshot{Method: method, URL: "http://127.0.0.1:9/wallet?amount=10"}
	block, err := RunDeterministicPrecheck(context.Background(), validators.DirectClient(""), f, snap,
		func(pr validators.ProbeResult) error { got = pr; return nil })
	if err != nil {
		t.Fatalf("RunDeterministicPrecheck: %v", err)
	}
	if block == "" && got.Outcome == "" {
		t.Fatal("precheck recorded nothing")
	}
	return got
}

func TestPrecheckRelaxesIdempotencyOnlyForMoney(t *testing.T) {
	const skipEvidence = "non-idempotent replay skipped"

	money := precheckOnda7Capture(t, "Double spend on coupon", "POST")
	if money.Class != "money" {
		t.Fatalf("money finding class=%q; want money", money.Class)
	}
	for _, ev := range money.Evidence {
		if ev == skipEvidence {
			t.Fatalf("money POST was skipped instead of probed: %v", money.Evidence)
		}
	}

	sqli := precheckOnda7Capture(t, "SQL injection in payment endpoint", "POST")
	if sqli.Class != "sqli" {
		t.Fatalf("sqli finding class=%q; want sqli", sqli.Class)
	}
	found := false
	for _, ev := range sqli.Evidence {
		if ev == skipEvidence {
			found = true
		}
	}
	if !found {
		t.Fatalf("sqli POST must keep the pinned skip: evidence=%v", sqli.Evidence)
	}
}

func TestPrecheckMoneyGetStillProbes(t *testing.T) {
	res := precheckOnda7Capture(t, "Balance rounding error", "GET")
	if res.Class != "money" {
		t.Fatalf("class=%q; want money", res.Class)
	}
	if strings.Contains(strings.Join(res.Evidence, " "), skipEvidenceMarker) {
		t.Fatalf("GET money was skipped: %v", res.Evidence)
	}
}

const skipEvidenceMarker = "non-idempotent replay skipped"

// The idempotency guard holds for a declared canary (a pure verbatim replay)
// and for any label that also names a non-money class: neither may replay a
// POST proof, nor hit a target when no traffic is bound.
func TestPrecheckGuardCoversCanaryAndMixedMoneyLabels(t *testing.T) {
	cases := []struct {
		name, vulnclass, canary, method, url, want string
	}{
		{"canary POST", "IDOR", "c0ffee00-1111-2222-3333-444455556666", "POST", "http://x.test/wallet/2", skipEvidenceMarker},
		{"canary unbound", "IDOR", "c0ffee00-1111-2222-3333-444455556666", "", "", "no bound traffic"},
		{"idor on wallet POST", "IDOR on wallet withdrawal", "", "POST", "http://x.test/wallet/2/withdraw?amount=10", skipEvidenceMarker},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &countingClient{doFn: func(*http.Request) (*validators.Capture, error) {
				return &validators.Capture{Status: 200, Body: []byte("ok")}, nil
			}}
			var got validators.ProbeResult
			f := &db.DBFinding{VulnClass: tc.vulnclass, Canary: tc.canary}
			snap := validators.Snapshot{Method: tc.method, URL: tc.url}
			if _, err := RunDeterministicPrecheck(context.Background(), c, f, snap, func(pr validators.ProbeResult) error { got = pr; return nil }); err != nil {
				t.Fatal(err)
			}
			if c.n != 0 {
				t.Fatalf("target received %d requests; the guard must send none (recorded %+v)", c.n, got)
			}
			if got.Outcome != validators.Inconclusive || !strings.Contains(strings.Join(got.Evidence, " "), tc.want) {
				t.Fatalf("recorded %+v; want inconclusive with %q", got, tc.want)
			}
		})
	}
}
