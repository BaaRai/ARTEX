package traffic

import (
	"context"
	"net/http"
	"testing"
)

func TestDiffBlindBooleanOracleDetectsTrueFalseSplit(t *testing.T) {
	tr, _ := openTraffic(t)
	htmlHdr := http.Header{"Content-Type": {"text/html; charset=utf-8"}}
	baseBody := []byte(`<html><body><h1>Item #42</h1><div class="details">Widget Pro in stock for immediate delivery</div></body></html>`)
	trueBody := []byte(`<html><body><h1>Item #42</h1><div class="details">Widget Pro in stock for immediate delivery</div></body></html>`)
	falseBody := []byte(`<html><body><h1>Not Found</h1><p>No matching item</p></body></html>`)

	b1 := seedFlowExchange(t, tr, "GET", "https://app.test/item?id=42", nil, nil, 200, htmlHdr, baseBody, 35)
	b2 := seedFlowExchange(t, tr, "GET", "https://app.test/item?id=42", nil, nil, 200, htmlHdr, baseBody, 40)
	p1 := seedFlowExchange(t, tr, "GET", "https://app.test/item?id=42+AND+1=1", nil, nil, 200, htmlHdr, trueBody, 38)
	f1 := seedFlowExchange(t, tr, "GET", "https://app.test/item?id=42+AND+1=2", nil, nil, 200, htmlHdr, falseBody, 36)

	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1, b2},
		ProbeIDs:    []string{p1},
		FalseIDs:    []string{f1},
	})
	if err != nil {
		t.Fatalf("DiffBlind failed: %v", err)
	}
	if res.Boolean == nil || !res.Boolean.BaselineStable || !res.Boolean.ProbeMatchesBase || res.Boolean.FalseMatchesBase == nil || *res.Boolean.FalseMatchesBase {
		t.Fatalf("unexpected boolean oracle: %+v", res.Boolean)
	}
	if !res.Boolean.BooleanBlindAnomaly {
		t.Fatalf("expected boolean_blind_anomaly=true: %+v", res.Boolean)
	}
}

func TestDiffBlindTimingOracleSeparatesConsistentDelayFromJitter(t *testing.T) {
	tr, _ := openTraffic(t)
	b1 := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=a", nil, nil, 200, nil, []byte(`{"ok":true}`), 80)
	b2 := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=b", nil, nil, 200, nil, []byte(`{"ok":true}`), 120)
	// Two consistent 5s sleep probes.
	p1 := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=sleep1", nil, nil, 200, nil, []byte(`{"ok":true}`), 5090)
	p2 := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=sleep2", nil, nil, 200, nil, []byte(`{"ok":true}`), 5140)
	// A fast probe simulating jitter when paired with a single spike.
	fast := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=fast", nil, nil, 200, nil, []byte(`{"ok":true}`), 95)

	// Consistent delay across 2 probes -> Confirmed.
	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1, b2},
		ProbeIDs:    []string{p1, p2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Timing == nil || !res.Timing.ConsistentDelay || res.Timing.DeltaMs < 4000 {
		t.Fatalf("expected consistent delay, got %+v", res.Timing)
	}

	// Single probe only -> Rejected (need >= 2 samples to rule out jitter).
	single, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1, b2},
		ProbeIDs:    []string{p1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if single.Timing.ConsistentDelay || single.Timing.SampleCountOK {
		t.Fatalf("single probe must not confirm consistent delay: %+v", single.Timing)
	}

	// Mixed spike + fast probe -> Rejected.
	jitter, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1, b2},
		ProbeIDs:    []string{p1, fast},
	})
	if err != nil {
		t.Fatal(err)
	}
	if jitter.Timing.ConsistentDelay {
		t.Fatalf("mixed spike + fast must not confirm consistent delay: %+v", jitter.Timing)
	}
}

func TestDiffBlindReflectionContextClassification(t *testing.T) {
	tr, _ := openTraffic(t)
	canary := `artx'"<>`
	htmlHdr := http.Header{
		"Content-Type": {"text/html"},
		"X-Echo":       {"val=" + canary},
	}
	body := `<html><body>` +
		`<p>Hello ` + canary + `</p>` +
		`<input value="prefix ` + canary + `">` +
		`<a data-x='` + canary + `'>link</a>` +
		`<script>var q = "` + canary + `";</script>` +
		`</body></html>`

	b1 := seedFlowExchange(t, tr, "GET", "https://app.test/echo?q=benign", nil, nil, 200, htmlHdr, []byte(`<html><body>ok</body></html>`), 20)
	p1 := seedFlowExchange(t, tr, "GET", "https://app.test/echo?q=canary", nil, nil, 200, htmlHdr, []byte(body), 20)

	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1},
		ProbeIDs:    []string{p1},
		Canary:      canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotContexts := map[string]bool{}
	for _, h := range res.Reflections {
		gotContexts[h.Context] = true
		if len(h.UnescapedMeta) < 4 {
			t.Errorf("expected unescaped meta chars for %+v", h)
		}
	}
	for _, want := range []string{"response_header", "html_text", "html_attr_double", "html_attr_single", "script_block"} {
		if !gotContexts[want] {
			t.Errorf("missing reflection context %q in %+v", want, res.Reflections)
		}
	}
}

func TestBlindDiffToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_blind_diff" {
			found = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_blind_diff must be read-only")
			}
		}
	}
	if !found {
		t.Fatal("traffic_blind_diff missing from Traffic.Tools()")
	}
}
