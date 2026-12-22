package db

import "testing"

// The metrics aggregate counts calls and errors across the always-on usage
// ledger, not the gated body-recording table (H6). Percentiles are global, so
// the test asserts the deltas.
func TestLLMCallMetrics(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	const task = "zz-llm-metrics-test"
	_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task)
	defer func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task) }()
	before, err := d.LLMCallMetrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []*LLMUsage{
		{TaskID: task, Status: "ok", LatencyMs: 100},
		{TaskID: task, Status: "ok", LatencyMs: 200},
		{TaskID: task, Status: "error", LatencyMs: 300},
	} {
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatal(err)
		}
	}
	after, err := d.LLMCallMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if after.Calls != before.Calls+3 || after.Errors != before.Errors+1 {
		t.Fatalf("calls %d->%d errors %d->%d, want +3/+1", before.Calls, after.Calls, before.Errors, after.Errors)
	}
}
