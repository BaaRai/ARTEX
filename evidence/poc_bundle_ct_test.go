package evidence

import "testing"

func TestEvaluatePoCStepContentTypeBoundary(t *testing.T) {
	step := PoCStep{Expected: PoCAssertion{ContentTypePrefix: "text/html"}}
	if res := EvaluatePoCStep(step, ObservedHTTPResponse{ContentType: "text/html-sandbox"}); res.Passed {
		t.Fatalf("text/html matched text/html-sandbox: %+v", res)
	}
	if res := EvaluatePoCStep(step, ObservedHTTPResponse{ContentType: "text/html; charset=utf-8"}); !res.Passed {
		t.Fatalf("text/html rejected text/html; charset=utf-8: %+v", res)
	}
	mixed := PoCStep{Expected: PoCAssertion{ContentTypePrefix: "Text/HTML; charset=utf-8"}}
	if res := EvaluatePoCStep(mixed, ObservedHTTPResponse{ContentType: "text/html"}); !res.Passed {
		t.Fatalf("normalized expected content type rejected text/html: %+v", res)
	}
	wild := PoCStep{Expected: PoCAssertion{ContentTypePrefix: "text/"}}
	if res := EvaluatePoCStep(wild, ObservedHTTPResponse{ContentType: "text/plain"}); !res.Passed {
		t.Fatalf("text/ rejected text/plain: %+v", res)
	}
	space := PoCStep{Expected: PoCAssertion{ContentTypePrefix: " "}}
	if res := EvaluatePoCStep(space, ObservedHTTPResponse{ContentType: "text/html"}); res.Passed {
		t.Fatalf("whitespace-only expectation accepted text/html: %+v", res)
	}
	if res := EvaluatePoCStep(space, ObservedHTTPResponse{}); res.Passed {
		t.Fatalf("whitespace-only expectation accepted omitted Content-Type: %+v", res)
	}
	paramOnly := PoCStep{Expected: PoCAssertion{ContentTypePrefix: "; charset=utf-8"}}
	if res := EvaluatePoCStep(paramOnly, ObservedHTTPResponse{}); res.Passed {
		t.Fatalf("parameter-only expectation accepted omitted Content-Type: %+v", res)
	}
}
