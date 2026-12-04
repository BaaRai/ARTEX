package db

import (
	"errors"
	"testing"
)

// Native rule variants (issue #96) at the database level: a variant is a child of a Sigma rule of the same run, in
// a format the routing lists for the run's assets, always unvalidated, and never part of a count of Sigma rules.

const (
	impervaAssets = `[{"id":1,"url":"https://w.example/","technologies":["Imperva"],"service_name":"https","service_type":"http"}]`
	webAssets     = `[{"id":1,"url":"http://h.example/","technologies":["nginx"],"service_name":"nginx","service_type":"http"}]`
)

// withAssets replaces the assets frozen in the snapshot of a run, which routing reads.
func (x *detLayer) withAssets(run int64, assets string) {
	x.t.Helper()
	x.exec(`UPDATE finding_detections SET snapshot = jsonb_set(snapshot, '{assets}', $2::jsonb) WHERE id=$1`, run, assets)
}

func impervaSigma(title string) DetectionRuleInput {
	r := sigmaRule(title)
	r.DataSource, r.Technology = "waf", "imperva"
	return r
}

const goodSuricata = `alert tcp any any -> $HOME_NET 80 (msg:"login probe"; flow:to_server; content:"/login"; sid:1000001; rev:1;)`

func TestVariantNeedsASigmaParentOfTheSameRun(t *testing.T) {
	x := newDetLayer(t, "detvarparent")
	run := x.runningRun(x.finding())
	x.withAssets(run, impervaAssets)
	variant := DetectionRuleInput{Stage: "attempt", Format: "waf_imperva", Title: "v", Body: "block /login"}

	// No parent at all.
	if _, err := x.d.RecordDetectionRule(x.ctx, run, variant); !errors.Is(err, ErrVariantNoParent) {
		t.Fatalf("a variant without a parent: err = %v, want ErrVariantNoParent", err)
	}
	sigma, err := x.d.RecordDetectionRule(x.ctx, run, impervaSigma("sigma"))
	if err != nil {
		t.Fatal(err)
	}

	// A parent of another run is refused by the key; the variant of another run's rule is not stored.
	other := x.runningRun(x.finding())
	x.withAssets(other, impervaAssets)
	foreign := variant
	foreign.ParentID = &sigma
	if _, err := x.d.RecordDetectionRule(x.ctx, other, foreign); err == nil {
		t.Error("a variant under a Sigma rule of another run was accepted")
	} else {
		requireViolation(t, "a parent from another run", errors.Unwrap(err), "23503", "fk_detection_rules_parent")
	}
	if n := x.count(`SELECT count(*) FROM detection_rules WHERE detection_id=$1`, other); n != 0 {
		t.Errorf("the refused variant left %d rows in the other run", n)
	}

	// The parent must be Sigma: a variant of a variant is refused (the schema alone would allow it).
	variant.ParentID = &sigma
	v1, err := x.d.RecordDetectionRule(x.ctx, run, variant)
	if err != nil {
		t.Fatalf("a variant of a Sigma rule of the same run: %v", err)
	}
	grand := DetectionRuleInput{ParentID: &v1, Stage: "attempt", Format: "waf_f5", Title: "g", Body: "x"}
	if _, err := x.d.RecordDetectionRule(x.ctx, run, grand); !errors.Is(err, ErrVariantParent) {
		t.Errorf("a variant of a variant: err = %v, want ErrVariantParent", err)
	}

	// A Sigma rule the server check rejected (stored as syntax_error) is not a parent.
	bad := impervaSigma("rejected")
	bad.Validation = "syntax_error"
	badID, err := x.d.RecordDetectionRule(x.ctx, run, bad)
	if err != nil {
		t.Fatal(err)
	}
	under := DetectionRuleInput{ParentID: &badID, Stage: "attempt", Format: "waf_imperva", Title: "u", Body: "x"}
	if _, err := x.d.RecordDetectionRule(x.ctx, run, under); !errors.Is(err, ErrVariantParent) {
		t.Errorf("a variant of a rejected rule: err = %v, want ErrVariantParent", err)
	}
}

func TestVariantFormatMustBeRouted(t *testing.T) {
	x := newDetLayer(t, "detvarroute")
	run := x.runningRun(x.finding())
	x.withAssets(run, impervaAssets)
	sigma, err := x.d.RecordDetectionRule(x.ctx, run, impervaSigma("sigma"))
	if err != nil {
		t.Fatal(err)
	}
	// The Imperva route lists waf_imperva (and sigma, kql); F5, Suricata and YARA are outside it.
	for _, tc := range []struct{ format, body string }{
		{"waf_f5", "when HTTP_REQUEST { }"},
		{"suricata", goodSuricata},
		{"yara", "rule a { condition: true }"},
	} {
		in := DetectionRuleInput{ParentID: &sigma, Stage: "attempt", Format: tc.format, Title: "v", Body: tc.body}
		if _, err := x.d.RecordDetectionRule(x.ctx, run, in); !errors.Is(err, ErrVariantRoute) {
			t.Errorf("a %s variant outside the routing: err = %v, want ErrVariantRoute", tc.format, err)
		}
	}
	if n := x.count(`SELECT count(*) FROM detection_rules WHERE parent_id=$1`, sigma); n != 0 {
		t.Errorf("refused variants left %d rows", n)
	}
	// The format of the routed pair is accepted; a Sigma rule of an unrouted pair has no variant at all.
	in := DetectionRuleInput{ParentID: &sigma, Stage: "attempt", Format: "waf_imperva", Title: "v", Body: "block /login"}
	if _, err := x.d.RecordDetectionRule(x.ctx, run, in); err != nil {
		t.Fatalf("the routed format: %v", err)
	}
	if _, err := x.d.RecordDetectionRule(x.ctx, run, in); !errors.Is(err, ErrVariantTwice) {
		t.Errorf("a second variant of the same format: err = %v, want ErrVariantTwice", err)
	}
	web, err := x.d.RecordDetectionRule(x.ctx, run, sigmaRule("web")) // nginx / http_access: not a route of these assets
	if err != nil {
		t.Fatal(err)
	}
	in.ParentID = &web
	if _, err := x.d.RecordDetectionRule(x.ctx, run, in); !errors.Is(err, ErrVariantRoute) {
		t.Errorf("a variant of a rule whose pair is not routed: err = %v, want ErrVariantRoute", err)
	}
}

func TestVariantIsStoredUnvalidatedAndInheritsItsParent(t *testing.T) {
	x := newDetLayer(t, "detvarstore")
	run := x.runningRun(x.finding())
	x.withAssets(run, impervaAssets)
	sigma, err := x.d.RecordDetectionRule(x.ctx, run, impervaSigma("sigma"))
	if err != nil {
		t.Fatal(err)
	}
	one := 1
	for name, in := range map[string]DetectionRuleInput{
		"validated":      {Validation: "validated"},
		"a positive hit": {PositiveHits: &one},
		"a baseline hit": {BaselineHits: &one},
	} {
		in.ParentID, in.Stage, in.Format, in.Title, in.Body = &sigma, "attempt", "waf_imperva", "v", "block /login"
		if _, err := x.d.RecordDetectionRule(x.ctx, run, in); err == nil {
			t.Errorf("a variant carrying %s was accepted", name)
		}
	}
	in := DetectionRuleInput{ParentID: &sigma, Stage: "success", Format: "waf_imperva", DataSource: "network", Technology: "other",
		Title: "v", Body: "block /login"}
	id, err := x.d.RecordDetectionRule(x.ctx, run, in)
	if err != nil {
		t.Fatal(err)
	}
	r, err := x.d.GetFindingDetectionRule(x.ctx, x.findingOf(run), id)
	if err != nil || r == nil {
		t.Fatalf("read back: %v %v", r, err)
	}
	if r.Validation != "unvalidated" || r.PositiveHits != nil || r.BaselineHits != nil {
		t.Errorf("the variant is %q with hits %v/%v, want unvalidated without hits", r.Validation, r.PositiveHits, r.BaselineHits)
	}
	if r.Stage != "attempt" || r.DataSource != "waf" || r.Technology != "imperva" || r.ParentID == nil || *r.ParentID != sigma {
		t.Errorf("the variant did not inherit its parent: stage=%s source=%s technology=%s parent=%v", r.Stage, r.DataSource, r.Technology, r.ParentID)
	}
}

func (x *detLayer) findingOf(run int64) int64 {
	x.t.Helper()
	return mustInt64(x.t, x.text(`SELECT finding_id::text FROM finding_detections WHERE id=$1`, run))
}

func TestVariantBodyChecks(t *testing.T) {
	x := newDetLayer(t, "detvarbody")
	f := x.finding()
	run := x.runningRun(f)
	x.withAssets(run, `[{"id":1,"url":"tcp://h.example:22","technologies":["OpenSSH"],"service_name":"ssh","service_type":"ssh"}]`)
	sigma := sigmaRule("ssh")
	sigma.DataSource, sigma.Technology = "auth", "ssh"
	parent, err := x.d.RecordDetectionRule(x.ctx, run, sigma)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(body string) DetectionRuleInput {
		return DetectionRuleInput{ParentID: &parent, Stage: "attempt", Format: "suricata", Title: "v", Body: body}
	}
	for name, body := range map[string]string{
		"a drop action":      `drop tcp any any -> any 22 (msg:"x"; sid:1;)`,
		"no sid":             `alert tcp any any -> any 22 (msg:"x";)`,
		"no msg":             `alert tcp any any -> any 22 (sid:1;)`,
		"two lines":          goodSuricata + "\n" + goodSuricata,
		"not a rule":         `please block ssh`,
		"a NUL byte":         "alert tcp any any -> any 22 (msg:\"x\"; sid:1;)\x00",
		"over the size cap":  `alert tcp any any -> any 22 (msg:"` + string(make([]byte, 1100)) + `"; sid:1;)`,
		"unbalanced quotes":  `alert tcp any any -> any 22 (msg:"x; sid:1;)`,
		"an empty body":      "",
		"only whitespace":    "   ",
		"a control sequence": "alert tcp any any -> any 22 (msg:\"x\u0007\"; sid:1;)",
	} {
		if _, err := x.d.RecordDetectionRule(x.ctx, run, mk(body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := x.d.RecordDetectionRule(x.ctx, run, mk(goodSuricata)); err != nil {
		t.Fatalf("a well-formed Suricata rule: %v", err)
	}
}

// FinishFindingDetection records the Sigma rules and their variants in one transaction, the variants by position.
func TestVariantsInTheFinishBatch(t *testing.T) {
	x := newDetLayer(t, "detvarbatch")
	f := x.finding()
	run := x.runningRun(f)
	x.withAssets(run, impervaAssets)
	finish := func(rules ...DetectionRuleInput) error {
		return x.d.FinishFindingDetection(x.ctx, run, DetectionFinish{Status: "completed", Outcome: "unvalidated", Rules: rules})
	}
	v := func(ref int) DetectionRuleInput {
		return DetectionRuleInput{ParentRef: ref, Stage: "attempt", Format: "waf_imperva", Title: "v", Body: "block /login"}
	}
	// A position that is not an earlier rule of the batch refuses the whole batch: nothing is stored, the run
	// stays running.
	for _, ref := range []int{2, 3, -1} { // itself, beyond the batch, negative
		if err := finish(impervaSigma("s"), v(ref)); err == nil {
			t.Errorf("parent position %d was accepted", ref)
		}
	}
	if err := finish(v(1), impervaSigma("s")); err == nil { // the parent comes after the variant
		t.Error("a variant before its parent was accepted")
	}
	if n := x.count(`SELECT count(*) FROM detection_rules WHERE detection_id=$1`, run); n != 0 || x.status(run) != "running" {
		t.Fatalf("after refused batches: %d rules, status %s; want 0 and running", n, x.status(run))
	}
	// The single-rule recorder takes no position.
	if _, err := x.d.RecordDetectionRule(x.ctx, run, v(1)); err == nil {
		t.Error("RecordDetectionRule accepted a parent position")
	}
	both := v(1)
	both.ParentID = new(int64)
	if err := finish(impervaSigma("s"), both); err == nil {
		t.Error("a rule with a parent id and a parent position was accepted")
	}
	if err := finish(impervaSigma("s"), v(1)); err != nil {
		t.Fatalf("finish with a variant: %v", err)
	}
	rules, err := x.d.ListDetectionRules(x.ctx, run)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules = %v err=%v", rules, err)
	}
	if rules[0].Format != "sigma" || rules[0].ParentID != nil || rules[1].ParentID == nil || *rules[1].ParentID != rules[0].ID || rules[1].Validation != "unvalidated" {
		t.Errorf("stored tree: %+v / %+v", rules[0], rules[1])
	}
	// The finding's counts are those of the Sigma rules: a variant is neither a rule nor validated.
	sums, err := x.d.DetectionSummariesForFindings(x.ctx, []int64{f})
	if err != nil {
		t.Fatal(err)
	}
	if s := sums[f]; s.RulesTotal != 1 || s.Validated != 0 {
		t.Errorf("summary = %+v, want one rule", s)
	}
}
