package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/validators"
)

// countingClient counts every request the validators send and answers through
// doFn. The zero client (doFn nil) never reaches a target.
type countingClient struct {
	n    int
	doFn func(*http.Request) (*validators.Capture, error)
}

func (c *countingClient) Do(ctx context.Context, req *http.Request) (*validators.Capture, error) {
	c.n++
	return c.doFn(req)
}

// reflectQ returns the value of ?q verbatim as an HTML paragraph: a GET page
// that reflects its query without escaping, so the raw XSS marker confirms on
// the first probe.
func reflectQ() *countingClient {
	return &countingClient{doFn: func(r *http.Request) (*validators.Capture, error) {
		return &validators.Capture{Status: 200, Body: []byte("<p>" + r.URL.Query().Get("q") + "</p>")}, nil
	}}
}

func recording(fn func(validators.ProbeResult) error) (recs *[]validators.ProbeResult, record func(validators.ProbeResult) error) {
	recs = &[]validators.ProbeResult{}
	record = func(pr validators.ProbeResult) error {
		*recs = append(*recs, pr)
		return fn(pr)
	}
	return
}

func TestRunDeterministicPrecheckNoVerifierNoRequests(t *testing.T) {
	c := &countingClient{}
	recs, record := recording(func(validators.ProbeResult) error { return nil })
	// Onda 7 repoint: "IDOR" used to be the no-verifier exemplar; the wave maps
	// it to access_control, so the exemplar moves to CSRF (still outside top-N).
	block, err := RunDeterministicPrecheck(context.Background(), c, &db.DBFinding{ID: 1, VulnClass: "CSRF"}, validators.Snapshot{URL: "https://x/?q=1"}, record)
	if err != nil {
		t.Fatal(err)
	}
	if block != "" || c.n != 0 || len(*recs) != 0 {
		t.Fatalf("block=%q requests=%d records=%d", block, c.n, len(*recs))
	}
}

func TestRunDeterministicPrecheckNoBoundTraffic(t *testing.T) {
	c := reflectQ()
	recs, record := recording(func(validators.ProbeResult) error { return nil })
	block, err := RunDeterministicPrecheck(context.Background(), c, &db.DBFinding{ID: 1, VulnClass: "XSS"}, validators.Snapshot{}, record)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"outcome=inconclusive", "no bound traffic"} {
		if !strings.Contains(block, want) {
			t.Fatalf("block=%q missing %q", block, want)
		}
	}
	if c.n != 0 {
		t.Fatal("inconclusive verdict must not hit the target", c.n)
	}
	pr := (*recs)[0]
	if pr.Class != "xss" || pr.Outcome != validators.Inconclusive {
		t.Fatalf("recorded=%+v", pr)
	}
}

func TestRunDeterministicPrecheckNonIdempotentSkipped(t *testing.T) {
	c := reflectQ()
	recs, record := recording(func(validators.ProbeResult) error { return nil })
	block, err := RunDeterministicPrecheck(context.Background(), c, &db.DBFinding{ID: 1, VulnClass: "SQL Injection"}, validators.Snapshot{Method: "POST", URL: "https://x/api?q=1"}, record)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"outcome=inconclusive", "non-idempotent replay skipped"} {
		if !strings.Contains(block, want) {
			t.Fatalf("block=%q missing %q", block, want)
		}
	}
	if c.n != 0 {
		t.Fatal("non-idempotent method must not be replayed", c.n)
	}
	if (*recs)[0].Class != "sqli" {
		t.Fatalf("canonical class = %q", (*recs)[0].Class)
	}
}

func TestRunDeterministicPrecheckConfirmsXSS(t *testing.T) {
	c := reflectQ()
	recs, record := recording(func(validators.ProbeResult) error { return nil })
	snap := validators.Snapshot{Method: "GET", URL: "https://x/page?q=1", Headers: map[string][]string{"Host": {"x"}}}
	block, err := RunDeterministicPrecheck(context.Background(), c, &db.DBFinding{ID: 1, VulnClass: "xss"}, snap, record)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"outcome=confirmed", "stable=true"} {
		if !strings.Contains(block, want) {
			t.Fatalf("block=%q missing %q", block, want)
		}
	}
	// CleanReplay x2 + baseline + first probe (early stop).
	if c.n != 4 {
		t.Fatalf("requests=%d, want 4 (clean-replay 2 + baseline 1 + probe 1)", c.n)
	}
	pr := (*recs)[0]
	if pr.Class != "xss" || pr.Outcome != validators.Confirmed || !pr.Stable {
		t.Fatalf("recorded=%+v", pr)
	}
}

func TestRunDeterministicPrecheckRecordErrorStillRenders(t *testing.T) {
	wantErr := errors.New("ledger down")
	block, err := RunDeterministicPrecheck(context.Background(), reflectQ(), &db.DBFinding{ID: 1, VulnClass: "XSS"}, validators.Snapshot{}, func(validators.ProbeResult) error { return wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(block, "DETERMINISTIC PRECHECK") {
		t.Fatalf("block=%q", block)
	}
}

func TestParseRequestHead(t *testing.T) {
	h := parseRequestHead("POST /login HTTP/1.1\nHost: target.example\n")
	if got := h["Host"]; len(got) != 1 || got[0] != "target.example" {
		t.Fatalf("host=%+v", got)
	}
	// Malformed (request line missing): fall back to plain Name: value lines,
	// skipping lines without a colon.
	h = parseRequestHead("x\nX-Multi: 1\nX-Multi: 2\n")
	if got := h["X-Multi"]; len(got) != 2 || got[0] != "1" || got[1] != "2" {
		t.Fatalf("multi=%+v", got)
	}
	if _, ok := h["X"]; ok {
		t.Fatal("colon-less line must be skipped")
	}
	if got := parseRequestHead(""); len(got) != 0 {
		t.Fatalf("empty=%+v", got)
	}
}
