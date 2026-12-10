package validators

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testClient() Client { return DirectClient("") }

// TP: q=x' surfaces an engine SQL error, the boolean variant changes the row
// count. Baseline is deterministic → CleanReplay stable.
func TestValidateSQLiConfirmsOnSignature(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "OR '1'='1"):
			fmt.Fprint(w, "RESULT_ROWS count=99\n")
		case strings.Contains(q, "'"):
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "Database error: SQLSTATE[42000] (0A000): Unclosed quotation mark\n")
		default:
			fmt.Fprint(w, "RESULT_ROWS count=3\nrow1\nrow2\nrow3\n")
		}
	})
	res := ValidateSQLi(context.Background(), testClient(), getSnapshot(cs.URL+"/search?q="))
	if res.Class != "sqli" {
		t.Fatalf("class = %q; want sqli", res.Class)
	}
	if res.Outcome != Confirmed {
		t.Fatalf("outcome = %q ev = %v; want confirmed", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable on a deterministic target: %v", res.Evidence)
	}
	if n := cs.hits.Load(); n > 6 {
		t.Fatalf("target received %d requests; hard ceiling is 6", n)
	}
	if len(res.Evidence) == 0 {
		t.Fatal("confirmed result carries no evidence")
	}
}

// FP: stable endpoint, no SQL signature, no status/body reaction to any probe,
// and no latency jump → refuted, and every candidate probe must have been
// attempted (ceiling math: replay 2 + baseline 1 + reaction probes 3 + blind-timing
// probes 3 = 9).
func TestValidateSQLiRefutesStableNonReactive(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello page\n")
	})
	res := ValidateSQLi(context.Background(), testClient(), getSnapshot(cs.URL+"/reflect?q=hello"))
	if res.Outcome != Refuted {
		t.Fatalf("outcome = %q ev = %v; want refuted", res.Outcome, res.Evidence)
	}
	if !res.Stable {
		t.Fatalf("baseline must be stable on a deterministic target: %v", res.Evidence)
	}
	if n := cs.hits.Load(); n > 9 {
		t.Fatalf("target received %d requests; hard ceiling is 9", n)
	}
}

// Edge: a 5s-slow endpoint beats the 3s probe timeout → inconclusive (no
// verdict, no confirmed either way).
func TestValidateSQLiInconclusiveOnSlowEndpoint(t *testing.T) {
	cs := countingTarget(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Second)
		fmt.Fprint(w, "ok\n")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res := ValidateSQLi(ctx, testClient(), getSnapshot(cs.URL+"/slow?q=1"))
	if res.Outcome != Inconclusive {
		t.Fatalf("outcome = %q ev = %v; want inconclusive (probe timeout)", res.Outcome, res.Evidence)
	}
}
