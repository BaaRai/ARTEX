package validators

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Onda 7 T2 — access_control class probes (BOLA/IDOR family). Pinned
// semantics, single-binding per the builder-check decision #3:
//
//   - CleanReplay first; unstable baseline -> inconclusive, as everywhere.
//   - The LAST numeric segment of the URL path identifies the object being
//     accessed; sibling objects (+1 and -1, cut to two variants) are probed
//     from the same captured request/headers/body.
//   - confirmed when a sibling answers 2xx with a non-empty body: the app
//     served another account's object without re-checking ownership.
//   - refuted when every sibling variant answers 401/403/404.
//   - inconclusive on any other status, transport failure, or when the path
//     carries no numeric id to swap.
//
// Documented heuristic limit: one binding means the second object is always
// synthesized from the first — a target that needs a differently-shaped id
// stays inconclusive and falls through to the LLM risk-gate (fail-open).

func TestValidateAccessControlConfirmsCrossAccountObject(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/42"):
			fmt.Fprint(w, `{"owner":"acct-42","invoice":"INV-42"}`)
		case strings.HasSuffix(r.URL.Path, "/43"):
			fmt.Fprint(w, `{"owner":"acct-43","invoice":"INV-43"}`) // neighbor leaks
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "not found")
		}
	})
	snap := getSnapshot(cs.URL + "/invoice/42")
	res := ValidateAccessControl(context.Background(), testClient(), snap)
	if res.Class != "access_control" || res.Outcome != Confirmed {
		t.Fatalf("class=%q outcome=%q ev=%v; want access_control/confirmed (sibling /43 served)", res.Class, res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n > 3+2 { // 2 replay + 1 baseline + 2 variants max
		t.Fatalf("target received %d hits; want <= 5", n)
	}
}

func TestValidateAccessControlRefutedWhenSiblingsDenied(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/42") {
			fmt.Fprint(w, `{"owner":"acct-42"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden) // 43 AND 41 both denied
		fmt.Fprint(w, "denied")
	})
	snap := getSnapshot(cs.URL + "/invoice/42")
	res := ValidateAccessControl(context.Background(), testClient(), snap)
	if res.Outcome != Refuted {
		t.Fatalf("outcome=%q ev=%v; want refuted (every sibling 403)", res.Outcome, res.Evidence)
	}
}

func TestValidateAccessControlInconclusiveOnServerError(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "boom")
	})
	snap := getSnapshot(cs.URL + "/invoice/42")
	res := ValidateAccessControl(context.Background(), testClient(), snap)
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome=%q ev=%v; want inconclusive on 5xx siblings", res.Outcome, res.Evidence)
	}
}

func TestValidateAccessControlInconclusiveWithoutNumericId(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"invoices":[]}`)
	})
	snap := getSnapshot(cs.URL + "/invoice/list")
	res := ValidateAccessControl(context.Background(), testClient(), snap)
	if res.Outcome != Inconclusive || !strings.Contains(strings.Join(res.Evidence, " "), "numeric id") {
		t.Fatalf("outcome=%q ev=%v; want inconclusive mentioning 'numeric id'", res.Outcome, res.Evidence)
	}
}

// --- paired bindings (the onda-8 candidate, now wired) -----------------------
//
// When the worker bound a sibling object (snap.Paired), the validator replays
// that REAL request under the proof's context instead of synthesizing id±1 — so
// non-numeric ids (GUID, slug) confirm exactly like numeric ones.

// The key value: a non-numeric proof id (id±1 cannot synthesize a neighbor) still
// CONFIRMS when a real sibling is bound and leaks.
func TestValidateAccessControlPairedConfirmsNonNumericSibling(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/abc-123"):
			fmt.Fprint(w, `{"owner":"acct-A","invoice":"abc-123"}`) // proof's own object
		case strings.HasSuffix(r.URL.Path, "/xyz-456"):
			fmt.Fprint(w, `{"owner":"acct-B","invoice":"xyz-456"}`) // sibling leaks (non-numeric id)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	proof := getSnapshot(cs.URL + "/invoice/abc-123") // no numeric segment → id±1 would fail
	sibling := getSnapshot(cs.URL + "/invoice/xyz-456")
	proof.Paired = &sibling
	res := ValidateAccessControl(context.Background(), testClient(), proof)
	if res.Outcome != Confirmed {
		t.Fatalf("outcome=%q ev=%v; want confirmed (paired sibling /xyz-456 served)", res.Outcome, res.Evidence)
	}
	if !strings.Contains(strings.Join(res.Evidence, " "), "paired sibling") {
		t.Fatalf("evidence should attribute the paired sibling: %v", res.Evidence)
	}
}

// The same non-numeric proof WITHOUT a paired sibling stays inconclusive — this
// pins that the paired binding is exactly what flips the verdict (the synthesis
// path cannot reach a non-numeric neighbor).
func TestValidateAccessControlNonNumericWithoutPairStaysInconclusive(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"owner":"acct-A"}`)
	})
	proof := getSnapshot(cs.URL + "/invoice/abc-123")
	res := ValidateAccessControl(context.Background(), testClient(), proof)
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome=%q ev=%v; want inconclusive (non-numeric id, no paired sibling)", res.Outcome, res.Evidence)
	}
}

// Paired sibling denied (403) => the boundary held => Refuted.
func TestValidateAccessControlPairedRefutesWhenSiblingDenied(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/xyz-456") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "denied")
			return
		}
		fmt.Fprint(w, `{"owner":"acct-A"}`)
	})
	proof := getSnapshot(cs.URL + "/invoice/abc-123")
	sibling := getSnapshot(cs.URL + "/invoice/xyz-456")
	proof.Paired = &sibling
	res := ValidateAccessControl(context.Background(), testClient(), proof)
	if res.Outcome != Refuted {
		t.Fatalf("outcome=%q ev=%v; want refuted (paired sibling 403)", res.Outcome, res.Evidence)
	}
}

// A paired sibling on another origin must never receive the proof's
// credentials: inconclusive, and that host sees zero requests.
func TestValidateAccessControlPairedOtherOriginNotReplayed(t *testing.T) {
	proofHost := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"owner":"acct-A"}`)
	})
	var leakedCookie atomic.Value
	other := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		leakedCookie.Store(r.Header.Get("Cookie"))
		fmt.Fprint(w, `{"owner":"acct-B"}`)
	})
	proof := getSnapshot(proofHost.URL + "/invoice/abc-123")
	proof.Headers = map[string][]string{"Cookie": {"session=proof-secret"}}
	sibling := getSnapshot(other.URL + "/invoice/xyz-456")
	proof.Paired = &sibling
	res := ValidateAccessControl(context.Background(), testClient(), proof)
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome=%q ev=%v; want inconclusive (cross-origin sibling)", res.Outcome, res.Evidence)
	}
	if n := other.hits.Load(); n != 0 {
		t.Fatalf("other origin received %d requests (cookie %v)", n, leakedCookie.Load())
	}
}

// Paired sibling answering 5xx => neither leak nor clean denial => Inconclusive.
func TestValidateAccessControlPairedInconclusiveOnServerError(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "boom")
	})
	proof := getSnapshot(cs.URL + "/invoice/abc-123")
	sibling := getSnapshot(cs.URL + "/invoice/xyz-456")
	proof.Paired = &sibling
	res := ValidateAccessControl(context.Background(), testClient(), proof)
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome=%q ev=%v; want inconclusive (paired sibling 5xx)", res.Outcome, res.Evidence)
	}
}
