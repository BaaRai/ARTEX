package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detect"
)

// Native rule variants (issue #96): the engine's own bounded model step and the agent's recording tool.

const (
	varWAFAssets  = `[{"id":1,"url":"https://w.example/","technologies":["Imperva SecureSphere"],"service_name":"https","service_type":"http"}]`
	varWebAssets  = `[{"id":1,"url":"http://h.example/","technologies":["nginx"],"service_name":"nginx","service_type":"http"}]`
	varSigmaWAF   = "title: login probe\nlogsource:\n  category: waf\ndetection:\n  s:\n    cs_uri_stem|contains: /login\n  condition: s\n"
	varSigmaWeb   = "title: login probe\nlogsource:\n  category: webserver\ndetection:\n  s:\n    cs_uri_stem|contains: /login\n  condition: s\n"
	varSuricataOK = `alert tcp any any -> $HOME_NET 80 (msg:"login probe"; content:"/login"; sid:1000001; rev:1;)`
)

func varRule(stage, source, tech, sigma string) map[string]any {
	r := detRule(stage, sigma)
	r["data_source"], r["technology"] = source, tech
	return r
}

func varAnswer(rule string, format, body string) map[string]any {
	return map[string]any{"rule": rule, "format": format, "title": "native " + format, "body": body, "covers": "the login probe", "does_not_cover": "encoded paths"}
}

func varS(variants ...map[string]any) string {
	if variants == nil {
		variants = []map[string]any{}
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "variants": variants})
	return string(raw)
}

// varHarness is a harness whose run is created with the given frozen assets and planted target text, before any
// worker runs. The model answers reconstruct and synthesise with one attempt rule for the route given.
func varHarness(t *testing.T, assets, source, tech, sigma string, variants func(int, llm.CompletionRequest) (string, string, error)) (*detHarness, int64) {
	t.Helper()
	h := newDetHarness(t, func(n int, req llm.CompletionRequest) (string, string, error) {
		switch req.System[0] {
		case detect.SystemReconstruct:
			return detR("attempt"), "end_turn", nil
		case detect.SystemSynthesise:
			return detS([]map[string]any{varRule("attempt", source, tech, sigma)}, "success", "post_exploitation", "agent_behavior"), "end_turn", nil
		}
		return "", "", fmt.Errorf("unexpected step")
	})
	h.model.variants = variants
	pg := h.a.s.m.pg
	if _, err := pg.Exec(`UPDATE findings SET summary='PLANTED-SUMMARY-7c1', evidence='PLANTED-EVIDENCE-7c1' WHERE id=$1`, h.a.finding); err != nil {
		t.Fatal(err)
	}
	id := h.startRun(h.a.finding)
	if _, err := pg.Exec(`UPDATE finding_detections SET snapshot = jsonb_set(snapshot, '{assets}', $2::jsonb) WHERE id=$1`, id, assets); err != nil {
		t.Fatal(err)
	}
	return h, id
}

func (h *detHarness) variantRows(id int64) (sigma, variants []*db.DetectionRule) {
	for _, r := range h.rules(id) {
		if r.Format == "sigma" {
			sigma = append(sigma, r)
		} else {
			variants = append(variants, r)
		}
	}
	return
}

// A run for a finding behind a routed WAF records a Sigma rule and a nested variant marked unvalidated; the
// variant's input is the Sigma rule and the reconstruction, never the finding's or the traffic's text; the run's
// outcome is that of the Sigma rule.
func TestDetectionEngineRecordsANestedUnvalidatedVariant(t *testing.T) {
	h, id := varHarness(t, varWAFAssets, "waf", "imperva", varSigmaWAF, func(int, llm.CompletionRequest) (string, string, error) {
		return varS(
			varAnswer("r1", "waf_imperva", "Block requests whose URL path contains /login"),
			varAnswer("r1", "suricata", varSuricataOK), // not listed for an Imperva route: refused
		), "end_turn", nil
	})
	h.e.validator = detValidatorFunc(func(detect.ValidateRequest) detect.ValidateResult {
		one, zero := 1, 0
		return detect.ValidateResult{State: detect.StateValidated, PositiveHits: &one, BaselineHits: &zero}
	})
	h.startWorkers()
	run := h.wait(id, "completed", "failed", "stopped")
	if run.Status != "completed" || run.Outcome != "validated" {
		t.Fatalf("run: %+v (a variant must not change the outcome of the Sigma rules)", run)
	}
	sigma, variants := h.variantRows(id)
	if len(sigma) != 1 || len(variants) != 1 {
		t.Fatalf("sigma %d variants %d", len(sigma), len(variants))
	}
	v := variants[0]
	if v.Format != "waf_imperva" || v.Validation != "unvalidated" || v.PositiveHits != nil || v.BaselineHits != nil ||
		v.ParentID == nil || *v.ParentID != sigma[0].ID || v.Stage != "attempt" || v.DataSource != "waf" || v.Technology != "imperva" {
		t.Errorf("variant: %+v", v)
	}
	if sigma[0].Validation != "validated" {
		t.Errorf("the Sigma parent keeps its own validation: %s", sigma[0].Validation)
	}
	if !strings.Contains(run.Summary, "1 native variant(s) recorded, not validated, 1 rejected") || !strings.HasPrefix(run.Summary, "Outcome validated. 1 Sigma rule(s) recorded") {
		t.Errorf("summary: %q", run.Summary)
	}
	if sum, err := h.a.s.m.pg.DetectionSummariesForFindings(context.Background(), []int64{h.a.finding}); err != nil || sum[h.a.finding].RulesTotal != 1 || sum[h.a.finding].Validated != 1 {
		t.Errorf("finding summary: %+v %v", sum[h.a.finding], err)
	}
	// Three calls: reconstruct, synthesise, variants; the third sees the accepted Sigma text and the reconstruction
	// only, framed as data, and nothing of the finding or the traffic.
	calls := h.model.all()
	if len(calls) != 3 || calls[2].req.System[0] != detect.SystemVariants {
		t.Fatalf("calls: %d", len(calls))
	}
	msg := calls[2].req.Messages[0].Content[0].Text
	if !strings.Contains(msg, "/login") || !strings.Contains(msg, "field=sigma_r1") || !strings.Contains(msg, "field=reconstruction") {
		t.Errorf("the variant step did not get the Sigma rule and the reconstruction:\n%s", msg)
	}
	for _, planted := range []string{"PLANTED-SUMMARY-7c1", "PLANTED-EVIDENCE-7c1", "operator note"} {
		if strings.Contains(msg, planted) {
			t.Errorf("the variant step saw %q", planted)
		}
	}
	if !strings.Contains(calls[0].req.Messages[0].Content[0].Text, "PLANTED-SUMMARY-7c1") {
		t.Error("the fixture's planted text does not reach the reconstruction step; the check above proves nothing")
	}
	if n := len(msg); n > detect.Budget(agent.Config{}.CompactionWindow()) {
		t.Errorf("the variant message is %d bytes, over the input budget", n)
	}
	if calls[2].req.Tools != nil || calls[2].purpose != "detection" {
		t.Errorf("variant call: tools=%v purpose=%q", calls[2].req.Tools, calls[2].purpose)
	}
	steps := h.steps(id)["synthesise"]
	if len(steps) != 2 || steps[1].Attempt != 3 || steps[1].Status != "ok" {
		t.Errorf("run log: %+v", steps)
	}
}

// A run with no native format routed records none and makes no extra model call.
func TestDetectionEngineMakesNoVariantCallWithoutANativeRoute(t *testing.T) {
	h, id := varHarness(t, varWebAssets, "http_access", "nginx", varSigmaWeb, func(int, llm.CompletionRequest) (string, string, error) {
		return "", "", fmt.Errorf("the variant step must not run")
	})
	h.startWorkers()
	run := h.wait(id, "completed", "failed", "stopped")
	if run.Status != "completed" {
		t.Fatalf("run: %+v", run)
	}
	if n := h.model.count(); n != 2 {
		t.Errorf("model calls %d, want 2 (no variant step)", n)
	}
	if _, variants := h.variantRows(id); len(variants) != 0 {
		t.Errorf("variants: %d", len(variants))
	}
	if strings.Contains(run.Summary, "native") {
		t.Errorf("summary: %q", run.Summary)
	}
	steps := h.steps(id)["synthesise"]
	if len(steps) != 2 || steps[1].Status != "skipped" || steps[1].Code != "no_native_format" {
		t.Errorf("run log: %+v", steps)
	}
}

// The step is bounded: two calls at most, a malformed answer costs one re-ask and then degrades to the Sigma rules,
// and what the model plants (fields, labels, formats) changes neither a parent nor a number of calls.
func TestDetectionEngineVariantStepIsBoundedAndDegrades(t *testing.T) {
	bad := []string{
		`{"v":1,"variants":[{"rule":"r1","format":"waf_imperva","title":"","body":"x","covers":"","does_not_cover":"","finding_id":42}]}`,
		`{"v":1,"variants":[{"rule":"r9","format":"waf_imperva","title":"","body":"x","covers":"","does_not_cover":""}]}`,
		`{"v":1,"variants":[{"rule":"r1","format":"kql","title":"","body":"T | where x","covers":"","does_not_cover":""}]}`,
		"Sure! Here are the variants.",
	}
	for i, answer := range bad {
		h, id := varHarness(t, varWAFAssets, "waf", "imperva", varSigmaWAF, func(int, llm.CompletionRequest) (string, string, error) {
			return answer, "end_turn", nil
		})
		h.startWorkers()
		run := h.wait(id, "completed", "failed", "stopped")
		h.stop()
		if run.Status != "completed" || run.Outcome != "unvalidated" {
			t.Fatalf("case %d: the Sigma rule must still be recorded: %+v", i, run)
		}
		if n := h.model.count(); n != 4 {
			t.Errorf("case %d: %d model calls, want 4 (the variant step is one call and one re-ask)", i, n)
		}
		if sigma, variants := h.variantRows(id); len(sigma) != 1 || len(variants) != 0 {
			t.Errorf("case %d: sigma %d variants %d", i, len(sigma), len(variants))
		}
		if !strings.Contains(run.Summary, "Native variants could not be produced.") {
			t.Errorf("case %d: summary %q", i, run.Summary)
		}
	}
}

// A provider error in the variant step does not fail a run whose Sigma rules were accepted.
func TestDetectionEngineVariantProviderErrorKeepsTheSigmaRules(t *testing.T) {
	h, id := varHarness(t, varWAFAssets, "waf", "imperva", varSigmaWAF, func(int, llm.CompletionRequest) (string, string, error) {
		return "", "", fmt.Errorf("provider down")
	})
	h.startWorkers()
	run := h.wait(id, "completed", "failed", "stopped")
	if run.Status != "completed" {
		t.Fatalf("run: %+v", run)
	}
	if sigma, variants := h.variantRows(id); len(sigma) != 1 || len(variants) != 0 {
		t.Errorf("sigma %d variants %d", len(sigma), len(variants))
	}
}

// A rule the server check or the validation rejected is no parent, and a run whose rules are all rejected makes no
// variant call. The variant step also never spends the repair budget: repairs and variants fit in the ceiling.
func TestDetectionEngineVariantsNeedAcceptedParentsAndKeepTheirOwnBudget(t *testing.T) {
	h, id := varHarness(t, varWAFAssets, "waf", "imperva", varSigmaWAF, func(int, llm.CompletionRequest) (string, string, error) {
		return "", "", fmt.Errorf("the variant step must not run")
	})
	inner := h.model.answer
	h.model.answer = func(n int, req llm.CompletionRequest) (string, string, error) {
		if req.System[0] == detect.SystemRepair {
			return "not a rule", "end_turn", nil // the repairs fail; the rule keeps its verdict
		}
		return inner(n, req)
	}
	h.e.validator = detValidatorFunc(func(detect.ValidateRequest) detect.ValidateResult {
		return detect.ValidateResult{State: detect.StateSyntaxError, Message: "bad"}
	})
	h.startWorkers()
	run := h.wait(id, "completed", "failed", "stopped")
	if run.Status != "completed" {
		t.Fatalf("run: %+v", run)
	}
	for _, c := range h.model.all() {
		if c.req.System[0] == detect.SystemVariants {
			t.Error("a variant call was made for a rule that failed to compile")
		}
	}
	h.stop()

	// A rule that finds nothing in the attack window is repaired twice and the variant step still runs, within the
	// ceiling of base calls, repairs and the variant step.
	h2, id2 := varHarness(t, varWAFAssets, "waf", "imperva", varSigmaWAF, func(int, llm.CompletionRequest) (string, string, error) {
		return varS(varAnswer("r1", "waf_imperva", "Block /login")), "end_turn", nil
	})
	h2.model.answer = func(n int, req llm.CompletionRequest) (string, string, error) {
		switch req.System[0] {
		case detect.SystemReconstruct:
			return detR("attempt"), "end_turn", nil
		case detect.SystemRepair:
			return detS([]map[string]any{varRule("attempt", "waf", "imperva", varSigmaWAF)}), "end_turn", nil
		}
		return detS([]map[string]any{varRule("attempt", "waf", "imperva", varSigmaWAF)}, "success", "post_exploitation", "agent_behavior"), "end_turn", nil
	}
	h2.e.validator = detValidatorFunc(func(detect.ValidateRequest) detect.ValidateResult {
		zero := 0
		return detect.ValidateResult{State: detect.StateNoHit, PositiveHits: &zero, BaselineHits: &zero}
	})
	h2.startWorkers()
	run = h2.wait(id2, "completed", "failed", "stopped")
	ceiling := 2*detect.MaxModelCallsPerStep + detect.MaxRepairRounds*detect.MaxModelCallsPerStep + detect.MaxModelCallsPerStep
	if n := h2.model.count(); run.Status != "completed" || n > ceiling || n != 2+detect.MaxRepairRounds+1 {
		t.Errorf("status %s, %d calls (ceiling %d)", run.Status, n, ceiling)
	}
	if _, variants := h2.variantRows(id2); len(variants) != 1 {
		t.Errorf("variants: %d", len(variants))
	}
}

// ---- the agent path --------------------------------------------------------------------------------------------

// The recording tool takes a native variant under a Sigma rule of the run, with the same refusals as the database.
func TestDetectorAgentRecordsVariantsThroughTheRecordingTool(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	s := h.a.s
	pg := s.m.pg
	run, c, _, err := pg.CreateFindingDetection(context.Background(), db.CreateDetectionInput{FindingID: h.a.finding, Path: "agent"})
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if ok, err := pg.StartAgentDetection(context.Background(), run.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	conv := c.ID
	sigmaBody := strings.ReplaceAll(agentSigma, `\n`, "\n")
	rec := func(extra map[string]any) string {
		m := map[string]any{"stage": "attempt", "data_source": "network", "technology": "", "title": "t", "rule_body": sigmaBody,
			"covers": "c", "does_not_cover": "d"}
		for k, v := range extra {
			m[k] = v
		}
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	out, isErr := callTool(t, s, "record_detection_rule", conv, rec(nil))
	if isErr {
		t.Fatal(out)
	}
	parent := h.rules(run.ID)[0].ID

	variant := func(format, body string, pid any) string {
		return rec(map[string]any{"format": format, "rule_body": body, "parent_rule_id": pid, "stage": "success", "data_source": "windows_security", "technology": "other"})
	}
	// Refused: no parent, a rule that does not exist, a format outside the routing (the fallback network route
	// lists Suricata only), KQL (never written by the agent), YARA (in no route), a Sigma rule with a parent, a
	// malformed Suricata rule.
	for name, in := range map[string]string{
		"no parent":                 variant("suricata", varSuricataOK, nil),
		"a missing parent":          variant("suricata", varSuricataOK, 987654321),
		"a format outside routing":  variant("waf_imperva", "block /login", parent),
		"kql":                       variant("kql", "T | where x", parent),
		"yara":                      variant("yara", "rule a { condition: true }", parent),
		"a malformed suricata rule": variant("suricata", "block everything", parent),
		"a sigma rule with parent":  rec(map[string]any{"parent_rule_id": parent}),
	} {
		if out, isErr := callTool(t, s, "record_detection_rule", conv, in); !isErr {
			t.Errorf("%s was accepted: %s", name, out)
		}
	}
	if n := len(h.rules(run.ID)); n != 1 {
		t.Fatalf("refused variants left %d rules", n)
	}
	out, isErr = callTool(t, s, "record_detection_rule", conv, variant("suricata", varSuricataOK, parent))
	if isErr || !strings.Contains(out, "unvalidated") {
		t.Fatalf("a routed variant: %v %s", isErr, out)
	}
	if out, isErr = callTool(t, s, "record_detection_rule", conv, variant("suricata", varSuricataOK, parent)); !isErr {
		t.Errorf("a second variant of the same format was accepted: %s", out)
	}
	rules := h.rules(run.ID)
	if len(rules) != 2 {
		t.Fatalf("rules: %d", len(rules))
	}
	v := rules[1]
	if v.Format != "suricata" || v.Validation != "unvalidated" || v.ParentID == nil || *v.ParentID != parent || v.Stage != "attempt" || v.DataSource != "network" || v.Technology != "" {
		t.Errorf("variant: %+v (stage, data source and technology come from the parent)", v)
	}
	// A variant does not change the run's outcome: it is computed from the Sigma rules.
	if _, err := pg.Exec(`UPDATE detection_rules SET validation='validated', positive_hits=1, baseline_hits=0 WHERE id=$1`, parent); err != nil {
		t.Fatal(err)
	}
	if outcome, err := s.detectionAgentOutcome(run.ID); err != nil || outcome != "validated" {
		t.Errorf("outcome %q %v, want validated", outcome, err)
	}
	// The context tool lists the formats a variant may have, per route.
	ctxOut, isErr := callTool(t, s, "get_finding_detection_context", conv, `{}`)
	if isErr || !strings.Contains(ctxOut, "variant_formats") || !strings.Contains(ctxOut, "suricata") {
		t.Errorf("context: %v %.400s", isErr, ctxOut)
	}
}
