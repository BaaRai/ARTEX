package evidence

import "testing"

func TestEvaluatePoCVerdictTruncatedMissingMarkerIsInconclusive(t *testing.T) {
	step := PoCStep{
		Index: 0,
		Role:  "proof",
		Expected: PoCAssertion{
			StatusCode:   200,
			BodyContains: []string{"SECRET_MARKER_AFTER_LIMIT"},
		},
	}
	bundle := &PoCBundle{Steps: []PoCStep{step}}

	resTrunc := EvaluatePoCStep(step, ObservedHTTPResponse{
		StatusCode:    200,
		Body:          []byte("prefix"),
		BodyTruncated: true,
	})
	if !resTrunc.BodyTruncated || len(resTrunc.MissingMarkers) != 1 {
		t.Fatalf("unexpected truncated step result: %+v", resTrunc)
	}
	if verdict, _ := EvaluatePoCVerdict(bundle, []StepEvalResult{resTrunc}); verdict != PoCVerdictInconclusive {
		t.Fatalf("truncated missing marker verdict = %q, want %q", verdict, PoCVerdictInconclusive)
	}

	resFull := EvaluatePoCStep(step, ObservedHTTPResponse{
		StatusCode:    200,
		Body:          []byte("prefix"),
		BodyTruncated: false,
	})
	if verdict, _ := EvaluatePoCVerdict(bundle, []StepEvalResult{resFull}); verdict != PoCVerdictNotReproduced {
		t.Fatalf("untruncated missing marker verdict = %q, want %q", verdict, PoCVerdictNotReproduced)
	}
}
