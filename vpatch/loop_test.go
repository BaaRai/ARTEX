package vpatch

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type scriptedSynth struct {
	rules []string
}

func (s *scriptedSynth) Synthesize(_ context.Context, in SynthesisInput) (string, error) {
	idx := in.Round - 1
	if idx >= len(s.rules) {
		idx = len(s.rules) - 1
	}
	return s.rules[idx], nil
}

type scriptedRetester struct {
	client *http.Client
}

func (r *scriptedRetester) Retest(ctx context.Context, proxyBaseURL string, _ int) (RetestOutcome, error) {
	// 1. Verify benign control still reaches upstream (200 OK).
	reqOK, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxyBaseURL+"/api/search?q=headphones", nil)
	respOK, err := r.client.Do(reqOK)
	if err != nil {
		return RetestOutcome{Verdict: "inconclusive", Notes: err.Error()}, nil
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		return RetestOutcome{Verdict: "inconclusive", Notes: "benign control did not return 200"}, nil
	}

	// 2. Test two SQLi exploit payloads through the Coraza shim.
	payloads := []struct {
		id  string
		uri string
	}{
		{"bypass-or", "/api/search?q=1'+OR+1=1--"},
		{"bypass-union", "/api/search?q=x+UNION+SELECT+password+FROM+users"},
	}
	var bypasses []Exchange
	for _, p := range payloads {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxyBaseURL+p.uri, nil)
		resp, err := r.client.Do(req)
		if err != nil {
			return RetestOutcome{Verdict: "inconclusive", Notes: err.Error()}, nil
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "LEAKED_DB_ROW") {
			bypasses = append(bypasses, Exchange{
				ID:     p.id,
				Method: http.MethodGet,
				URL:    "http://target.local" + p.uri,
				Source: "bypass",
			})
		}
	}
	if len(bypasses) > 0 {
		return RetestOutcome{Verdict: "reproduced", Bypasses: bypasses, Notes: "exploit bypassed virtual patch"}, nil
	}
	return RetestOutcome{Verdict: "fixed", Notes: "all exploit variants blocked and benign control passed"}, nil
}

func TestRunConvergenceLoopConvergesAfterBypassAndFalsePositive(t *testing.T) {
	// Mock vulnerable target server: leaks DB row on OR 1=1 or UNION SELECT.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := strings.ToLower(r.URL.Query().Get("q"))
		if strings.Contains(q, "or 1=1") || strings.Contains(q, "union select") {
			_, _ = io.WriteString(w, `{"rows":["LEAKED_DB_ROW"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"rows":["normal item"]}`)
	}))
	defer target.Close()

	// Round 1: overbroad rule -> rejected by shadow 0% FP gate.
	// Round 2: blocks OR 1=1 only -> passes shadow gate, bypassed by UNION SELECT in live retest.
	// Round 3: blocks both OR 1=1 and UNION SELECT -> passes shadow 0% FP and live retest returns fixed!
	synth := &scriptedSynth{
		rules: []string{
			`SecRule REQUEST_URI "@beginsWith /api/search" "id:900200,phase:1,deny,status:403,msg:'Too broad'"`,
			`SecRule REQUEST_URI "@beginsWith /api/search" "id:900201,phase:2,chain,deny,status:403,msg:'Block OR 1=1'"
SecRule ARGS:q "@rx (?i)or\s+1=1" "t:urlDecodeUni"`,
			`SecRule REQUEST_URI "@beginsWith /api/search" "id:900202,phase:2,chain,deny,status:403,msg:'Block SQLi'"
SecRule ARGS:q "@rx (?i)(or\s+1=1|union\s+select)" "t:urlDecodeUni"`,
		},
	}

	proofs := []Exchange{{ID: "proof-1", Method: "GET", URL: target.URL + "/api/search?q=1'+OR+1=1--"}}
	corpus := BuildCorpus([]Exchange{
		{ID: "ok-1", Method: "GET", URL: target.URL + "/api/search?q=headphones"},
		{ID: "ok-2", Method: "GET", URL: target.URL + "/api/search?q=keyboard"},
	}, nil)

	res, err := RunConvergenceLoop(context.Background(), LoopConfig{
		FindingID:   42,
		Title:       "SQL Injection on /api/search",
		VulnClass:   "sqli",
		Severity:    "high",
		Summary:     "q parameter injectable",
		UpstreamURL: target.URL,
		Proofs:      proofs,
		Corpus:      corpus,
		MaxRounds:   5,
		Synthesizer: synth,
		Retester:    &scriptedRetester{client: target.Client()},
	})
	if err != nil {
		t.Fatalf("RunConvergenceLoop failed: %v", err)
	}
	if res.Status != "verified" {
		t.Fatalf("expected verified status, got %q (iterations=%+v)", res.Status, res.Iterations)
	}
	if len(res.Iterations) != 3 {
		t.Fatalf("expected convergence on round 3, got %d iterations", len(res.Iterations))
	}
	if res.Iterations[0].Shadow == nil || res.Iterations[0].Shadow.FalsePositives == 0 {
		t.Fatalf("expected round 1 to be caught by shadow FP gate: %+v", res.Iterations[0])
	}
	if res.Iterations[1].Retest == nil || res.Iterations[1].Retest.Verdict != "reproduced" || len(res.Iterations[1].Retest.Bypasses) != 1 {
		t.Fatalf("expected round 2 to capture 1 live bypass: %+v", res.Iterations[1])
	}
	if res.Iterations[2].Retest == nil || res.Iterations[2].Retest.Verdict != "fixed" {
		t.Fatalf("expected round 3 fixed verdict: %+v", res.Iterations[2])
	}
	if !strings.Contains(res.FinalRulesConf, "900202") {
		t.Fatalf("expected final rules from round 3, got:\n%s", res.FinalRulesConf)
	}
}
