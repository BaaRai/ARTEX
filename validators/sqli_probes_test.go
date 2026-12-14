package validators

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// sqliFuncClient turns the Client interface into a scripted function so each
// validator path (stable, drifting, failing, reacting) is one deterministic
// call sequence. Index-based scripts pin the exact request order the pinned
// budget documents: CleanReplay x2, baseline x1, then probes in build order.
type sqliFuncClient func(call int, req *http.Request) (*Capture, error)

// callCounter wraps a script with an incrementing call index (Do is sequential
// here by construction — CleanReplay and ValidateSQLi never fan out concurrently).
type callCounter struct {
	n int
	f sqliFuncClient
}

func (c *callCounter) Do(ctx context.Context, req *http.Request) (*Capture, error) {
	i := c.n
	c.n++
	return c.f(i, req)
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

const sqliOkBody = "product list"

func okCapture() *Capture { return &Capture{Status: 200, Body: []byte(sqliOkBody)} }

func getSnap(rawQuery string) Snapshot {
	s := Snapshot{Method: http.MethodGet, URL: "https://t.example/p"}
	if rawQuery != "" {
		s.URL += "?" + rawQuery
	}
	return s
}

func joinEvidence(res ProbeResult) string { return strings.Join(res.Evidence, " | ") }

// --- ValidateSQLi outcome paths -------------------------------------------

func TestValidateSQLiRefutedOnStableBaseline(t *testing.T) {
	c := &callCounter{f: func(int, *http.Request) (*Capture, error) { return okCapture(), nil }}
	res := ValidateSQLi(context.Background(), c, getSnap("a=1&b=2"))
	if res.Class != "sqli" || res.Outcome != Refuted || !res.Stable {
		t.Fatalf("want stable+refuted, got %+v", res)
	}
	// 2 replays + 1 baseline + 5 reaction probes (a+',a+",b+',b+",boolean-a)
	// + 3 blind-timing probes (mysql/pg/mssql sleep) = 11 calls.
	if c.n != 11 {
		t.Fatalf("expected 11 requests (2 replay + 1 baseline + 5 reaction + 3 timing), got %d", c.n)
	}
	if !strings.Contains(joinEvidence(res), "no reaction across 5 probes") {
		t.Fatalf("evidence missing probe census: %q", joinEvidence(res))
	}
	if !strings.Contains(joinEvidence(res), "3 timing probes") {
		t.Fatalf("evidence missing timing census: %q", joinEvidence(res))
	}
}

func TestValidateSQLiConfirmsEarlyOnErrorResponse(t *testing.T) {
	c := &callCounter{f: func(i int, _ *http.Request) (*Capture, error) {
		if i < 3 { // replays + clean baseline
			return okCapture(), nil
		}
		return &Capture{Status: 200, Body: []byte("SQLSTATE[42000]: syntax error")}, nil
	}}
	res := ValidateSQLi(context.Background(), c, getSnap("a=1"))
	if res.Outcome != Confirmed {
		t.Fatalf("want confirmed, got %+v (%s)", res, joinEvidence(res))
	}
	if !strings.Contains(joinEvidence(res), "sql-error-signature") {
		t.Fatalf("evidence must name the signature: %q", joinEvidence(res))
	}
	// One attributed reaction stops the run: exactly one probe fired.
	if c.n != 4 {
		t.Fatalf("expected early stop after 4 requests, got %d", c.n)
	}
}

func TestValidateSQLiConfirmsOnStatusChange(t *testing.T) {
	c := &callCounter{f: func(i int, r *http.Request) (*Capture, error) {
		// replays + clean baseline, and the harmless control a=1a, stay 200.
		if i < 3 || r.URL.Query().Get("a") == "1a" {
			return okCapture(), nil
		}
		return &Capture{Status: 500, Body: []byte(sqliOkBody)}, nil
	}}
	res := ValidateSQLi(context.Background(), c, getSnap("a=1"))
	if res.Outcome != Confirmed || !strings.Contains(joinEvidence(res), "status 200->500") {
		t.Fatalf("want confirmed via status change: %+v (%s)", res, joinEvidence(res))
	}
}

func TestValidateSQLiInconclusiveOnUnstableBaseline(t *testing.T) {
	c := &callCounter{f: func(i int, _ *http.Request) (*Capture, error) {
		body := "stable"
		if i%2 == 1 {
			body = "drifted"
		}
		return &Capture{Status: 200, Body: []byte(body)}, nil
	}}
	res := ValidateSQLi(context.Background(), c, getSnap("a=1"))
	if res.Outcome != Inconclusive || res.Stable {
		t.Fatalf("want inconclusive+unstable, got %+v", res)
	}
	if c.n != 2 {
		t.Fatalf("probes must be skipped on unstable baseline: %d calls", c.n)
	}
	if !strings.Contains(joinEvidence(res), "probes skipped: unstable baseline") {
		t.Fatalf("evidence must explain the skip: %q", joinEvidence(res))
	}
}

func TestValidateSQLiInconclusiveOnTransportError(t *testing.T) {
	boom := errors.New("connection reset")
	c := &callCounter{f: func(i int, _ *http.Request) (*Capture, error) {
		if i < 3 {
			return okCapture(), nil
		}
		return nil, boom
	}}
	res := ValidateSQLi(context.Background(), c, getSnap("a=1"))
	if res.Outcome != Inconclusive {
		t.Fatalf("transport failure must stay inconclusive, got %+v", res)
	}
	if !strings.Contains(joinEvidence(res), "probe a+") || !strings.Contains(joinEvidence(res), "connection reset") {
		t.Fatalf("evidence must carry the probe label and error: %q", joinEvidence(res))
	}
}

func TestValidateSQLiNoInjectableFields(t *testing.T) {
	c := &callCounter{f: func(int, *http.Request) (*Capture, error) { return okCapture(), nil }}
	res := ValidateSQLi(context.Background(), c, getSnap(""))
	if res.Outcome != Inconclusive || !res.Stable {
		t.Fatalf("want stable+inconclusive, got %+v", res)
	}
	if c.n != 3 {
		t.Fatalf("expected only replay x2 + baseline, got %d calls", c.n)
	}
	if !strings.Contains(joinEvidence(res), "no injectable query/form field") {
		t.Fatalf("evidence must say why nothing was probed: %q", joinEvidence(res))
	}
}

// --- buildSqliProbes: deterministic order, form handling, hard cap ---------

func TestBuildSqliProbesOrderSortedAndCapped(t *testing.T) {
	probes := buildSqliProbes(getSnap("b=1&a=2&c=3&d=4&e=5"))
	if len(probes) != sqliProbeCap {
		t.Fatalf("want the hard cap of %d probes, got %d", sqliProbeCap, len(probes))
	}
	// Labels render payloads through %q, so a single quote appears as "'".
	wantLabels := []string{`a+"'"`, `a+"\""`, `b+"'"`, `b+"\""`, `c+"'"`, `c+"\""`}
	for i, p := range probes {
		if p.label != wantLabels[i] {
			t.Fatalf("probe %d label = %q, want %q (sorted query keys, quote pair)", i, p.label, wantLabels[i])
		}
	}
}

func TestBuildSqliProbesBooleanVariantAppendsToFieldValue(t *testing.T) {
	probes := buildSqliProbes(getSnap("a=2"))
	last := probes[len(probes)-1]
	if !strings.Contains(last.label, "x' OR '1'='1") {
		t.Fatalf("last probe must be the boolean variant, got %q", last.label)
	}
	got, err := url.Parse(last.snap.URL)
	if err != nil {
		t.Fatal(err)
	}
	if v := got.Query().Get("a"); v != "2x' OR '1'='1" {
		t.Fatalf("boolean payload must append to the recorded value, got %q", v)
	}
	// The pre-boolean probes kept the untouched sibling params intact.
	first, _ := url.Parse(probes[0].snap.URL)
	if first.Query().Get("a") != "1'" && first.Query().Get("a") != "2'" {
		t.Fatalf("quote probe must append one quote, got %q", first.Query().Get("a"))
	}
}

func TestBuildSqliProbesFromFormFirstTwoFields(t *testing.T) {
	snap := Snapshot{
		Method:  http.MethodPost,
		URL:     "https://t.example/search",
		Headers: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:    []byte("q=x&p=1&z=ignored"),
	}
	probes := buildSqliProbes(snap)
	// No query keys -> form probes on the first two sorted fields (p, q),
	// then the boolean variant on the first form field (p). z stays untouched.
	var labels []string
	for _, pr := range probes {
		labels = append(labels, pr.label)
	}
	want := []string{`form:p+"'"`, `form:p+"\""`, `form:q+"'"`, `form:q+"\""`, `p+"x' OR '1'='1"`}
	if strings.Join(labels, "|") != strings.Join(want, "|") {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
	last, err := url.ParseQuery(string(probes[len(probes)-1].snap.Body))
	if err != nil {
		t.Fatal(err)
	}
	if v := last.Get("p"); v != "1x' OR '1'='1" {
		t.Fatalf("form boolean payload wrong: %q", v)
	}
	if v := last.Get("q"); v != "x" {
		t.Fatalf("sibling form field mutated: %q", v)
	}
}

func TestBuildSqliProbesMalformedURLEmpty(t *testing.T) {
	snap := getSnap("")
	snap.URL = "https://t.example/%zz"
	if probes := buildSqliProbes(snap); len(probes) != 0 {
		t.Fatalf("unparseable URL must yield no probes, got %d", len(probes))
	}
}

// --- helpers ---------------------------------------------------------------

func TestFormFieldsCases(t *testing.T) {
	formCT := map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}}
	if names, _, ok := formFields(Snapshot{Body: nil}, 2); ok || names != nil {
		t.Fatalf("empty body must not report a form: ok=%v", ok)
	}
	if _, _, ok := formFields(Snapshot{Body: []byte("a=1"), Headers: map[string][]string{"Content-Type": {"application/json"}}}, 2); ok {
		t.Fatal("json content-type must not count as form")
	}
	names, vals, ok := formFields(Snapshot{Body: []byte("a=1&b=2&c=3"), Headers: formCT}, 2)
	if !ok || strings.Join(names, ",") != "a,b" {
		t.Fatalf("want first two sorted fields a,b; got %v ok=%v", names, ok)
	}
	if vals.Get("c") != "3" {
		t.Fatal("returned values must keep every field, not just the named ones")
	}
}

func TestFirstFieldPrecedence(t *testing.T) {
	if got := firstField([]string{"q"}, []string{"p"}); got != "q" {
		t.Fatalf("query keys win: %q", got)
	}
	if got := firstField(nil, []string{"p"}); got != "p" {
		t.Fatalf("form fallback expected: %q", got)
	}
	if got := firstField(nil, nil); got != "" {
		t.Fatalf("empty expected: %q", got)
	}
}

func TestCloneValuesIsIndependent(t *testing.T) {
	orig := url.Values{"a": {"1", "2"}}
	cl := cloneValues(orig)
	cl["a"][0] = "mutated"
	cl.Set("b", "new")
	if orig["a"][0] != "1" || len(orig) != 1 {
		t.Fatalf("clone shared state with the original: %#v", orig)
	}
}

func TestSqliReactionClassification(t *testing.T) {
	base := &Capture{Status: 200, Body: []byte(sqliOkBody)}
	hash := sha256Of(base.Body)
	if reason, ok := sqliReaction(base, hash, &Capture{Status: 200, Body: []byte(sqliOkBody)}); ok {
		t.Fatalf("identical reply must not react: %q", reason)
	}
	if reason, ok := sqliReaction(base, hash, &Capture{Status: 200, Body: []byte("ORA-12541: TNS")}); !ok ||
		!strings.HasPrefix(reason, "sql-error-signature") {
		t.Fatalf("engine signature must confirm: %q %v", reason, ok)
	}
	if reason, ok := sqliReaction(base, hash, &Capture{Status: 500, Body: []byte(sqliOkBody)}); !ok ||
		reason != "status 200->500" {
		t.Fatalf("status change must confirm: %q %v", reason, ok)
	}
	if reason, ok := sqliReaction(base, hash, &Capture{Status: 200, Body: []byte(sqliOkBody + "extra")}); !ok ||
		!strings.HasPrefix(reason, "body delta size") {
		t.Fatalf("body delta must confirm: %q %v", reason, ok)
	}
}
