package llmpolicy

import (
	"testing"
	"time"
)

func TestInFlightBudgetWait(t *testing.T) {
	const observed = `openai: status 402: {"error":{"message":"This request would exceed your available credits given your current in-flight requests. Retry after in-flight requests settle, or add credits.","code":402,"metadata":{"reason":"in_flight_budget_exhausted","limit_source":"openrouter_in_flight_budget","headers":{"Retry-After":"120"},"provider_name":null}}}`
	cases := []struct {
		name string
		msg  string
		want time.Duration
		ok   bool
	}{
		{"provider wait", observed, 2 * time.Minute, true},
		{"short numeric wait", `status 402: {"reason":"in_flight_budget_exhausted","retry-after":5}`, 5 * time.Second, true},
		{"long wait is capped", `status 402: {"reason":"in_flight_budget_exhausted","Retry-After":"86400"}`, 2 * time.Minute, true},
		{"no wait given", `status 402: {"reason": "in_flight_budget_exhausted"}`, 30 * time.Second, true},
		{"zero wait", `status 402: {"reason":"in_flight_budget_exhausted","Retry-After":"0"}`, 30 * time.Second, true},
		{"no credit left", `status 402: {"error":{"message":"Insufficient credits","code":402}}`, 0, false},
		{"no credit left with a wait", `status 402: {"error":{"message":"Insufficient credits"},"Retry-After":"120"}`, 0, false},
		{"prose only", `status 402: retry after in-flight requests settle`, 0, false},
		{"echoed inside a string", `status 402: {"message":"{\"reason\":\"in_flight_budget_exhausted\"}"}`, 0, false},
		{"other status", `status 403: {"reason":"in_flight_budget_exhausted"}`, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := InFlightBudgetWait(tc.msg)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("InFlightBudgetWait = %v, %v, want %v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
	if !IsQuotaExhaustedMessage(observed) {
		t.Fatal("the refusal must stay a quota error, so a chain with another profile fails over")
	}
}
