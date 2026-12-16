package traffic

import (
	"context"
	"net/http"
	"strings"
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

	// A probe that differs from the baseline is not an oracle on its own: an
	// error page, a filter or a changing page differs too.
	noFalse, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if noFalse.Boolean.BooleanBlindAnomaly || noFalse.Boolean.ProbeMatchesBase {
		t.Fatalf("a divergence without false_ids was called an anomaly: %+v", noFalse.Boolean)
	}

	// One baseline exchange cannot show that the page is stable.
	oneBase, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1}, ProbeIDs: []string{p1}, FalseIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if oneBase.Boolean.BaselineStable || oneBase.Boolean.BooleanBlindAnomaly {
		t.Fatalf("a single baseline exchange gave an anomaly: %+v", oneBase.Boolean)
	}

	// Every probe counts, not the first of each group: here the second true
	// probe behaves as the false ones do, so the condition decides nothing.
	p2 := seedFlowExchange(t, tr, "GET", "https://app.test/item?id=42+AND+2=2", nil, nil, 200, htmlHdr, falseBody, 37)
	mixed, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, p2}, FalseIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if mixed.Boolean.BooleanBlindAnomaly || mixed.Boolean.ProbeMatchesBase {
		t.Fatalf("true probes that disagree gave an anomaly: %+v", mixed.Boolean)
	}

	// The same split with the baseline on the false side.
	reverse, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{f1, p2}, FalseIDs: []string{p1}})
	if err != nil {
		t.Fatal(err)
	}
	if !reverse.Boolean.BooleanBlindAnomaly {
		t.Fatalf("expected the reversed split to be an anomaly: %+v", reverse.Boolean)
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

	// One baseline exchange -> Rejected: its own duration may be the outlier.
	oneBase, err := tr.DiffBlind(context.Background(), BlindDiffRequest{
		BaselineIDs: []string{b1},
		ProbeIDs:    []string{p1, p2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if oneBase.Timing.ConsistentDelay || oneBase.Timing.SampleCountOK {
		t.Fatalf("a single baseline exchange must not confirm a delay: %+v", oneBase.Timing)
	}

	// A duration of 0 is an exchange that was not timed (recorded before
	// durations were, or imported): as a baseline it would make any probe slow.
	untimed := seedFlowExchange(t, tr, "GET", "https://app.test/search?q=old", nil, nil, 200, nil, []byte(`{"ok":true}`), 0)
	for name, req := range map[string]BlindDiffRequest{
		"untimed baseline": {BaselineIDs: []string{b1, untimed}, ProbeIDs: []string{p1, p2}},
		"untimed probe":    {BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, p2, untimed}},
	} {
		got, err := tr.DiffBlind(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got.Timing.ConsistentDelay || got.Timing.SampleCountOK {
			t.Fatalf("%s must give no timing verdict: %+v", name, got.Timing)
		}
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
		if len(h.UnescapedMeta) < 4 || h.Transformed {
			t.Errorf("expected a verbatim hit with its unescaped meta chars for %+v", h)
		}
	}
	for _, want := range []string{"response_header", "html_text", "html_attr_double", "html_attr_single", "script_block"} {
		if !gotContexts[want] {
			t.Errorf("missing reflection context %q in %+v", want, res.Reflections)
		}
	}
}

// An application that encodes the meta characters sends back only the letters
// of the canary. That reflection must be listed, marked as transformed, with a
// snippet that shows what became of the rest; and a canary whose letters the
// page shows anyway (the baseline has them) must list nothing.
func TestDiffBlindReportsTransformedReflection(t *testing.T) {
	tr, _ := openTraffic(t)
	canary := `artx7'"<>`
	htmlHdr := http.Header{"Content-Type": {"text/html"}}
	encoded := `<html><body><p>Results for artx7&#39;&quot;&lt;&gt;</p><input value="artx7&#39;&quot;&lt;&gt;"></body></html>`

	base := seedFlowExchange(t, tr, "GET", "https://app.test/find?q=benign", nil, nil, 200, htmlHdr, []byte(`<html><body><p>Results for benign</p></body></html>`), 20)
	probe := seedFlowExchange(t, tr, "GET", "https://app.test/find?q=canary", nil, nil, 200, htmlHdr, []byte(encoded), 20)

	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{base}, ProbeIDs: []string{probe}, Canary: canary})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reflections) != 2 {
		t.Fatalf("want 2 transformed reflections, got %+v", res.Reflections)
	}
	contexts := map[string]bool{}
	for _, h := range res.Reflections {
		contexts[h.Context] = true
		if !h.Transformed || len(h.UnescapedMeta) != 0 {
			t.Errorf("an encoded reflection was reported as verbatim: %+v", h)
		}
		if !strings.Contains(h.Snippet, "artx7&#39;&quot;&lt;&gt;") {
			t.Errorf("the snippet does not show the encoded canary: %q", h.Snippet)
		}
	}
	if !contexts["html_text"] || !contexts["html_attr_double"] {
		t.Errorf("contexts = %v, want html_text and html_attr_double", contexts)
	}

	// The page shows "Results" with or without the probe: a canary built on
	// that word proves no reflection.
	word, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{base}, ProbeIDs: []string{probe}, Canary: `Results'"<>`})
	if err != nil {
		t.Fatal(err)
	}
	if len(word.Reflections) != 0 {
		t.Fatalf("a word of the page was reported as a reflection: %+v", word.Reflections)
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
