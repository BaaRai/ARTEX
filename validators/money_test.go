package validators

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Onda 7 T2 — money class probes. Pinned semantics (documented heuristic):
//
//   - CleanReplay first; unstable baseline -> inconclusive (probes skipped),
//     same precondition as every other class.
//   - Amount-like query params and the first two form fields are perturbed
//     (doubled, then zeroed) using the SAME vocabulary as
//     intercept.MoneyWritePattern (amount|value|price|quantity|qty|total|sum|
//     fee|rate|deposit|withdraw|topup|credit|debit), cut to the probe cap.
//   - confirmed when a probe response contains the perturbed value: the
//     application tracks the number the operator cares about (echo or derived
//     total), which is the deterministic floor of "money moved correctly".
//   - inert bodies across all probes -> refuted. No amount-like param ->
//     inconclusive (nothing to probe).
//
// A mutating target whose own state drifts between identical replays stays
// inconclusive by design — the LLM risk-gate still weighs it (fail-open).

func TestValidateMoneyConfirmsWhenResponseTracksPerturbedAmount(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "total=%s", r.FormValue("amount"))
	})
	snap := getSnapshot(cs.URL + "/wallet?amount=10")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Class != "money" || res.Outcome != Confirmed {
		t.Fatalf("class=%q outcome=%q ev=%v; want money/confirmed", res.Class, res.Outcome, res.Evidence)
	}
	// Ceiling: 2 replay + 1 baseline + at most moneyProbeCap probes.
	if n := cs.hits.Load(); n > 3+moneyProbeCap {
		t.Fatalf("target received %d hits; want <= %d", n, 3+moneyProbeCap)
	}
	if !res.Stable {
		t.Errorf("stable should be true on an echo server")
	}
}

func TestValidateMoneyFormBodyPath(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "total=%s", r.FormValue("amount"))
	})
	snap := Snapshot{
		Method:  http.MethodPost,
		URL:     cs.URL + "/wallet",
		Headers: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("amount=10"),
	}
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Confirmed {
		t.Fatalf("outcome=%q ev=%v; want confirmed via the form-field path", res.Outcome, res.Evidence)
	}
}

func TestValidateMoneyRefutedOnInertBodies(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "static-ok")
	})
	snap := getSnapshot(cs.URL + "/wallet?amount=10&total=5")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Refuted {
		t.Fatalf("outcome=%q ev=%v; want refuted (no body tracked any perturbation)", res.Outcome, res.Evidence)
	}
}

func TestValidateMoneyInconclusiveWithoutAmountParam(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	})
	snap := getSnapshot(cs.URL + "/wallet")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Inconclusive || !strings.Contains(strings.Join(res.Evidence, " "), "no amount-like parameter") {
		t.Fatalf("outcome=%q ev=%v; want inconclusive with 'no amount-like parameter'", res.Outcome, res.Evidence)
	}
	// Nothing to perturb: a (possibly mutating) binding must not be replayed.
	if n := cs.hits.Load(); n != 0 {
		t.Fatalf("target received %d requests; want 0 (no probe, no replay)", n)
	}
}

func TestValidateMoneyInconclusiveOnUnstableBaseline(t *testing.T) {
	var n atomic.Int32
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "counter=%d", n.Add(1)) // drifts on every hit
	})
	snap := getSnapshot(cs.URL + "/wallet?amount=10")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Inconclusive || res.Stable {
		t.Fatalf("outcome=%q stable=%t; want inconclusive/unstable", res.Outcome, res.Stable)
	}
	// Unstable baseline must skip every probe: only the 2 replay hits landed.
	if h := cs.hits.Load(); h != 2 {
		t.Fatalf("hits=%d; want exactly 2 (replay only, probes skipped)", h)
	}
}

// Reviewer R2: a bare "20" matched by raw Contains confirms against ANY "0"-
// bearing noise ("120", "20.5"). Boundary-anchored matching must refute.
func TestValidateMoneyRefutedOnNumericNoise(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":120,"version":"20.5","ok":true}`)
	})
	defer cs.Close()
	snap := getSnapshot(cs.URL + "/wallet?amount=10")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %s, want refuted — 120/20.5 are not 20", res.Outcome)
	}
}

// Reviewer R2: amount=0 doubles to the same bare "0" probe — the duplicate is
// skipped, so an inert body costs ONE probe instead of two identical ones.
func TestValidateMoneySkipsIdenticalZeroProbe(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true}`)
	})
	defer cs.Close()
	snap := getSnapshot(cs.URL + "/wallet?amount=0")
	res := ValidateMoney(context.Background(), testClient(), snap)
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %s, want refuted", res.Outcome)
	}
	if n := cs.hits.Load(); n > 3 {
		t.Errorf("hits = %d, want <= 3 — zero probe must not repeat", n)
	}
}
