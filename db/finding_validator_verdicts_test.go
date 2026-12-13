package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The validator must not receive finder-authored prose, even by accident when
// a new finding field is added later: the projection is allow-list based.
func TestBlindValidatorContextExcludesFinderProse(t *testing.T) {
	taskID := int64(42)
	f := &DBFinding{
		ID:                  7,
		TaskID:              &taskID,
		AssetIDs:            []int64{11, 12},
		Name:                "SECRET_NAME",
		Summary:             "SECRET_SUMMARY",
		Evidence:            "SECRET_EVIDENCE",
		Severity:            "SECRET_SEVERITY",
		Report:              "SECRET_REPORT",
		Counterevidence:     "SECRET_COUNTEREVIDENCE",
		ConfidenceRationale: "SECRET_RATIONALE",
		VerificationNote:    "SECRET_NOTE",
		PoELevel:            4,
	}
	tr := &FindingTraffic{Bindings: []FindingTrafficBinding{{
		Role: "baseline",
		Note: "SECRET_TRAFFIC_NOTE",
		Snapshot: TrafficEvidenceSnapshot{
			ID: "ctrl1", SourceTrafficID: "ctrl-source",
			URL: "https://in-scope.test/SECRET_PATH", ReqHead: "Authorization: SECRET_TOKEN\n",
		},
	}}}
	assertions := []FindingAssertion{{
		Role: "baseline", Kind: "not_match", TrafficID: "ctrl1",
		Spec:   json.RawMessage(`{"kind":"body_quote","spec":{"quote":"x"}}`),
		Result: "pass", Detail: "SECRET_EVALUATOR_DETAIL",
	}}

	ctx := NewBlindValidatorContext(f, tr, assertions)
	raw, err := json.Marshal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"SECRET_NAME", "SECRET_SUMMARY", "SECRET_EVIDENCE", "SECRET_SEVERITY",
		"SECRET_REPORT", "SECRET_COUNTEREVIDENCE", "SECRET_RATIONALE", "SECRET_NOTE",
		"SECRET_TRAFFIC_NOTE", "SECRET_PATH", "SECRET_TOKEN", "SECRET_EVALUATOR_DETAIL",
		`"result"`, `"detail"`, `"poe_level"`,
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("blind context leaked %q: %s", forbidden, raw)
		}
	}
	if ctx.FindingID != 7 || ctx.TaskID == nil || *ctx.TaskID != 42 {
		t.Fatalf("ids not projected: %+v", ctx)
	}
	if len(ctx.AssetIDs) != 2 || ctx.AssetIDs[0] != 11 {
		t.Fatalf("asset ids not projected: %+v", ctx.AssetIDs)
	}
	if len(ctx.Traffic) != 1 || ctx.Traffic[0].Role != "baseline" || ctx.Traffic[0].TrafficID != "ctrl1" || ctx.Traffic[0].SourceTrafficID != "ctrl-source" {
		t.Fatalf("traffic ids not projected: %+v", ctx.Traffic)
	}
	if len(ctx.Assertions) != 1 || ctx.Assertions[0].Role != "baseline" || ctx.Assertions[0].Kind != "not_match" || string(ctx.Assertions[0].Spec) != `{"kind":"body_quote","spec":{"quote":"x"}}` {
		t.Fatalf("assertion spec not projected: %+v", ctx.Assertions)
	}
}

func TestBlindValidatorContextNilInputs(t *testing.T) {
	ctx := NewBlindValidatorContext(nil, nil, nil)
	if ctx.FindingID != 0 || ctx.Traffic != nil || ctx.Assertions != nil {
		t.Fatalf("nil inputs should yield an empty context, got %+v", ctx)
	}
}

func TestValidatorVerdictInputValidation(t *testing.T) {
	for name, in := range map[string]FindingValidatorVerdictInput{
		"missing validator": {Verdict: ValidatorAgree},
		"bad verdict":       {Validator: "validator#1", Verdict: "verified"},
		"long reason":       {Validator: "validator#1", Verdict: ValidatorReject, Reason: strings.Repeat("x", 8001)},
		"long traffic id":   {Validator: "validator#1", Verdict: ValidatorAgree, BaselineTrafficID: strings.Repeat("x", 257)},
	} {
		if err := in.validate(); err == nil {
			t.Errorf("%s: want validation error", name)
		}
	}
	if err := (FindingValidatorVerdictInput{Validator: "validator#1", Verdict: ValidatorInconclusive}).validate(); err != nil {
		t.Fatal(err)
	}
	if !ValidValidatorVerdict(ValidatorAgree) || ValidValidatorVerdict("verified") {
		t.Fatal("verdict whitelist is wrong")
	}
}

func TestRecordFindingValidatorVerdictGraphAndSelfCheck(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("blind validator verdicts", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	rec, err := d.Exploration(tk.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, ExplorationID: tk.ExplorationID, Worker: "finder#1",
		VulnClass: "IDOR", Severity: "medium", Summary: "candidate",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = d.RecordFindingValidatorVerdict(t.Context(), rec.FindingID, FindingValidatorVerdictInput{
		Validator: "finder#1", Verdict: ValidatorAgree, BaselineTrafficID: "ctrl", VerificationTrafficID: "repro",
	})
	if !errors.Is(err, ErrSelfValidation) {
		t.Fatalf("finder self-validation: got %v, want ErrSelfValidation", err)
	}

	agree, err := d.RecordFindingValidatorVerdict(t.Context(), rec.FindingID, FindingValidatorVerdictInput{
		Validator: "validator#1", Verdict: ValidatorAgree, Reason: "control stable, repro confirmed",
		BaselineTrafficID: "ctrl", VerificationTrafficID: "repro",
	})
	if err != nil {
		t.Fatal(err)
	}
	if agree.NodeID == nil || agree.Verdict != ValidatorAgree {
		t.Fatalf("agree verdict not stored properly: %+v", agree)
	}
	var edges int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges
WHERE rel=$1 AND src_id=$2 AND dst_id=$3`, RelValidates, *agree.NodeID, rec.NodeID).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Fatalf("want one validates edge, got %d", edges)
	}

	reject, err := d.RecordFindingValidatorVerdict(t.Context(), rec.FindingID, FindingValidatorVerdictInput{
		Validator: "validator#2", Verdict: ValidatorReject, Reason: "control also triggered",
	})
	if err != nil {
		t.Fatal(err)
	}
	latest, err := d.LatestFindingValidatorVerdict(context.Background(), rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.ID != reject.ID || latest.Verdict != ValidatorReject {
		t.Fatalf("latest verdict should be the rejection: %+v", latest)
	}
}
