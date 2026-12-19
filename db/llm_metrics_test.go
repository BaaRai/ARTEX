package db

import "testing"

// The metrics aggregate counts calls and errors across the recorded LLM calls
// (H6). Percentiles are global, so the test asserts the deltas.
func TestLLMCallMetrics(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	const task = "zz-llm-metrics-test"
	_, _ = d.DeleteLLMRecords(task)
	defer func() { _, _ = d.DeleteLLMRecords(task) }()
	before, err := d.LLMCallMetrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*LLMRecord{
		{TaskID: task, SessionID: "s", Status: "ok", LatencyMs: 100},
		{TaskID: task, SessionID: "s", Status: "ok", LatencyMs: 200},
		{TaskID: task, SessionID: "s", Status: "error", Error: "boom", LatencyMs: 300},
	} {
		if err := d.InsertLLMRecord(r); err != nil {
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
