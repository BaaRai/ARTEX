package validators

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"path"
	"strings"
	"testing"
	"time"
)

// Pinned fixture semantics (onda 2.4, Task 4): each class gets a true positive
// (confirmed), a false positive (refuted) and an edge case. Budget rules are the
// Task 3 ones: clean replay 2 + baseline 1 + at most 6 probes, 3s per probe,
// early stop on the first attributed verdict. Request math is asserted exactly
// per fixture because every handler is deterministic.
const xssPayload = `<img src=x onerror=axcvx>`

// --- XSS -------------------------------------------------------------------

// TP: target reflects the query param raw; the appended payload comes back
// unescaped -> confirmed on the first probe (replay 2 + baseline 1 + probe 1 = 4).
func TestValidateXSSConfirmsRawReflection(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "result: %s\n", r.URL.Query().Get("q"))
	})
	res := ValidateXSS(context.Background(), testClient(), getSnapshot(cs.URL+"/search?q=a"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable on a deterministic target: %v", res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; early stop wants exactly 4", n)
	}
	if !strings.Contains(strings.Join(res.Evidence, "; "), "unescaped") {
		t.Fatalf("confirmed evidence must attribute the unescaped reflection: %v", res.Evidence)
	}
}

// FP: target reflects the param but HTML-escapes it (&lt;img does not count)
// -> refuted on the first probe.
func TestValidateXSSRefutesEscapedReflection(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "result: %s\n", html.EscapeString(r.URL.Query().Get("q")))
	})
	res := ValidateXSS(context.Background(), testClient(), getSnapshot(cs.URL+"/search?q=a"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted (escaped reflection)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; escaped hit stops at probe 1 (total 4)", n)
	}
}

// An escaped first field says nothing about the next one: b reflects raw ->
// confirmed (2+1+2 = 5); the old code refuted on a's escaping.
func TestValidateXSSKeepsProbingPastEscapedField(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		fmt.Fprintf(w, "a: %s\nb: %s\n", html.EscapeString(q.Get("a")), q.Get("b"))
	})
	res := ValidateXSS(context.Background(), testClient(), getSnapshot(cs.URL+"/search?a=x&b=y"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed via b", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 5 {
		t.Fatalf("target received %d requests; want 5", n)
	}
}

// Edge: constant page, payload never reflected -> inconclusive (reflection is
// the only signal; DOM XSS stays a documented limitation).
func TestValidateXSSInconclusiveWhenNotReflected(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello page\n")
	})
	res := ValidateXSS(context.Background(), testClient(), getSnapshot(cs.URL+"/search?q=a"))
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome = %q ev = %v; want inconclusive (not reflected)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; want 4 (single param, single probe)", n)
	}
}

// --- SSTI ------------------------------------------------------------------

// sstiEngine mimics a template engine that evaluates all four syntaxes of
// sstiPayloads to sstiEvaluatedTo.
var sstiEngine = func() *strings.Replacer {
	var pairs []string
	for _, p := range sstiPayloads {
		pairs = append(pairs, p, sstiEvaluatedTo)
	}
	return strings.NewReplacer(pairs...)
}()

// TP: the engine evaluates the first payload -> the product appears where the
// baseline never had it -> confirmed on probe 1.
func TestValidateSSTIConfirmsEvaluatedPayload(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "v=%s\n", sstiEngine.Replace(r.URL.Query().Get("q")))
	})
	res := ValidateSSTI(context.Background(), testClient(), getSnapshot(cs.URL+"/page?q=a"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable on a deterministic target: %v", res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; evaluation stops at probe 1 (total 4)", n)
	}
}

// TP on a page that already shows "49" (a price, a count): the old 7*7 probe
// could not attribute it and refuted a live engine.
func TestValidateSSTIConfirmsOnPageShowing49(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "49 items in cart\nv=%s\n", sstiEngine.Replace(r.URL.Query().Get("q")))
	})
	res := ValidateSSTI(context.Background(), testClient(), getSnapshot(cs.URL+"/page?q=a"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed", res.Outcome, res.Evidence)
	}
}

// Edge: the baseline already carries the evaluated product -> nothing can be
// attributed either way: inconclusive, probes skipped (2+1 = 3).
func TestValidateSSTIBaselineWithProductIsInconclusive(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "order=%s\nv=%s\n", sstiEvaluatedTo, r.URL.Query().Get("q"))
	})
	res := ValidateSSTI(context.Background(), testClient(), getSnapshot(cs.URL+"/page?q=a"))
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome = %q ev = %v; want inconclusive (baseline carries %s)", res.Outcome, res.Evidence, sstiEvaluatedTo)
	}
	if n := cs.hits.Load(); n != 3 {
		t.Fatalf("target received %d requests; want 3 (no probes)", n)
	}
}

// FP: raw echo of the payload text (unrendered) carries the expression but
// never its product on a stable baseline -> all 4 probes attempted, refuted
// (2+1+4 = 7).
func TestValidateSSTIRefutesRawEcho(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "v=%s\n", r.URL.Query().Get("q"))
	})
	res := ValidateSSTI(context.Background(), testClient(), getSnapshot(cs.URL+"/page?q=a"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 7 {
		t.Fatalf("target received %d requests; want 7 (all 4 payloads attempted)", n)
	}
}

// Edge: stable constant page with no evaluation at all -> refuted (nothing to
// attribute to template rendering).
func TestValidateSSTIRefutesStableConstant(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "total=3\n")
	})
	res := ValidateSSTI(context.Background(), testClient(), getSnapshot(cs.URL+"/page?q=a"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted (stable, none evaluated)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 7 {
		t.Fatalf("target received %d requests; want 7", n)
	}
}

// --- Path traversal ----------------------------------------------------------

const passwdBody = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemons:/:/\n"

// TP: a file server rooted at /srv/www/files that joins the decoded path
// without containment serves /etc/passwd (root: line) -> confirmed on the
// first path-segment probe. Only a probe that really resolves there counts.
func TestValidateTraversalConfirmsOnRootMarker(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if path.Join("/srv/www/files", strings.TrimPrefix(r.URL.Path, "/files/")) == "/etc/passwd" {
			fmt.Fprint(w, passwdBody)
			return
		}
		fmt.Fprint(w, "no file\n")
	})
	res := ValidateTraversal(context.Background(), testClient(), getSnapshot(cs.URL+"/files/doc?ref=1"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable on a deterministic target: %v", res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; first marker hit stops the run (total 4)", n)
	}
}

// FP: stable target never serves secret content -> 3 probes (two path markers +
// one query candidate), refuted (2+1+3 = 6).
func TestValidateTraversalRefutesWithoutMarker(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "no file\n")
	})
	res := ValidateTraversal(context.Background(), testClient(), getSnapshot(cs.URL+"/files/doc?ref=1"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 6 {
		t.Fatalf("target received %d requests; want 6 (all 3 probes attempted)", n)
	}
}

// Edge: bare host URL, no path segment and no query candidate -> nothing to
// probe -> inconclusive (replay 2 + baseline 1 = 3).
func TestValidateTraversalInconclusiveNothingToProbe(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "home\n")
	})
	res := ValidateTraversal(context.Background(), testClient(), getSnapshot(cs.URL))
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome = %q ev = %v; want inconclusive (nothing to probe)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 3 {
		t.Fatalf("target received %d requests; want 3 (no probes sent)", n)
	}
}

// --- SSRF --------------------------------------------------------------------

// ssrfApp simulates an application that fetches the url param server-side: the
// blackhole makes the fetch slow (TP) or hang past the probe timeout (edge).
func ssrfApp(slow time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u == ssrfBlackhole {
			time.Sleep(slow)
		}
		fmt.Fprintf(w, "fetched=%s\n", u)
	}
}

// TP: pointing the url param at the blackhole delays the response far beyond
// 2x the (fast) baseline latency -> confirmed on probe 1.
func TestValidateSSRFConfirmsOnLatencyDelta(t *testing.T) {
	cs := countingTarget(t, ssrfApp(500*time.Millisecond))
	res := ValidateSSRF(context.Background(), testClient(), getSnapshot(cs.URL+"/fetch?url=https://example.com/"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed (latency delta)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; want 4", n)
	}
}

// FP: identical fast responses for every url value -> refuted after the single
// blackhole probe (2+1+1 = 4).
func TestValidateSSRFRefutesFastIdentical(t *testing.T) {
	cs := countingTarget(t, ssrfApp(0))
	res := ValidateSSRF(context.Background(), testClient(), getSnapshot(cs.URL+"/fetch?url=https://example.com/"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted (fast, identical)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; want 4", n)
	}
}

// Edge: the blackhole fetch hangs past the 3s probe timeout; for SSRF a probe
// timeout IS the confirmation signal (the target waited on the remote fetch).
func TestValidateSSRFConfirmsOnProbeTimeout(t *testing.T) {
	cs := countingTarget(t, ssrfApp(8*time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := ValidateSSRF(ctx, testClient(), getSnapshot(cs.URL+"/fetch?url=https://example.com/"))
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed (probe timeout)", res.Outcome, res.Evidence)
	}
	if n := cs.hits.Load(); n != 4 {
		t.Fatalf("target received %d requests; want 4 (one blackhole probe)", n)
	}
}

// --- Class dispatch -----------------------------------------------------------

// MatchClass is the single source of truth shared by the confirmed-gate and
// the retest pre-check: loose free-text vulnclass labels from the planner must
// map onto the canonical probes (five injection classes since onda 2.4 plus
// money/access_control since onda 7); anything else is out of scope. Pattern
// order IS priority: injection classes precede the business ones so a label
// like "SQL injection in payment endpoint" stays sqli.
func TestMatchClassMatrix(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"SQL Injection", "sqli", true},
		{"sql injection on /search", "sqli", true},
		{"Blind SQL Injection", "sqli", true},
		{"SQLi", "sqli", true},
		{"XSS", "xss", true},
		{"Cross-Site Scripting (Reflected)", "xss", true},
		{"Stored XSS", "xss", true},
		{"SSTI", "ssti", true},
		{"Server-Side Template Injection", "ssti", true},
		{"Path Traversal", "traversal", true},
		{"Directory traversal", "traversal", true},
		{"LFI", "traversal", true},
		{"SSRF", "ssrf", true},
		{"SQL injection in payment endpoint", "sqli", true}, // ordering pin: injection wins
		{"IDOR", "access_control", true},
		{"BOLA on invoice", "access_control", true},
		{"Broken object level authorization", "access_control", true},
		{"IDOR on account 42", "access_control", true},
		{"Horizontal privilege escalation", "access_control", true},
		{"Double-spend on coupon", "money", true},
		{"Balance rounding error", "money", true},
		{"Money transfer missing authorization", "money", true},
		{"Payment page refresh bug", "money", true},
		{"Withdrawal without re-reading balance", "money", true},
		{"IDOR on wallet withdrawal", "access_control", true}, // money never wins over another class
		{"Privilege escalation via payment API", "access_control", true},
		{"CSRF", "", false},
	}
	for _, c := range cases {
		got, ok := MatchClass(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("MatchClass(%q) = (%q, %t); want (%q, %t)", c.in, got, ok, c.want, c.ok)
		}
	}
}

// ForClass hands out the probe function per canonical class and nil outside
// the top-N, so callers can branch without importing each class separately.
// Dispatch is verified behaviorally: each returned function must run its own
// class (a dead endpoint fails the replay inconclusively but keeps the label).
func TestForClassDispatch(t *testing.T) {
	classes := []struct{ in, want string }{
		{"sqli", "sqli"},
		{"xss", "xss"},
		{"ssti", "ssti"},
		{"traversal", "traversal"},
		{"ssrf", "ssrf"},
		{"money", "money"},
		{"access_control", "access_control"},
	}
	for _, c := range classes {
		fn := ForClass(c.in)
		if fn == nil {
			t.Fatalf(`ForClass(%q) = nil; want a probe function`, c.in)
		}
		res := fn(context.Background(), testClient(), getSnapshot("http://127.0.0.1:9/none?q=a"))
		if res.Class != c.want {
			t.Errorf(`ForClass(%q) produced class %q; want %q`, c.in, res.Class, c.want)
		}
	}
	// "idor" is a LABEL (MatchClass maps it to access_control), not a canonical
	// class: dispatch stays nil for it.
	if ForClass("idor") != nil {
		t.Error(`ForClass("idor") must be nil (labels go through MatchClass first)`)
	}
}
