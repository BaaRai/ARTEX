package db

import "testing"

func TestToolUsageLedger(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const (
		toolA = "zz_test_tool_usage_a"
		toolB = "zz_test_tool_usage_b"
	)
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key IN ($1,$2)`, toolA, toolB)
	}
	cleanup()
	defer cleanup()

	rows := []*ToolUsage{
		{ToolKey: toolA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, IntentID: 7},
		{ToolKey: toolA, AgentKey: "planner", TaskID: 992, ExplorationID: 6},
		{ToolKey: toolA, AgentKey: "chatbot", SessionID: "conv-1"},
		{ToolKey: toolB, AgentKey: "worker", TaskID: 991},
	}
	for _, row := range rows {
		if err := d.InsertToolUsage(row); err != nil {
			t.Fatalf("insert %s: %v", row.ToolKey, err)
		}
	}

	counts, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if got := counts[toolA]; got != 3 {
		t.Errorf("%s calls: want 3, got %d", toolA, got)
	}
	if got := counts[toolB]; got != 1 {
		t.Errorf("%s calls: want 1, got %d", toolB, got)
	}
}

// Latency percentiles and outcomes come from the usage ledger, scoped to a
// task, and rows without a recorded duration are excluded rather than zeroed.
func TestToolLatencyStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	const tool = "zz_test_tool_latency"
	cleanup := func() { _, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key = $1`, tool) }
	cleanup()
	defer cleanup()
	for _, row := range []*ToolUsage{
		{ToolKey: tool, ExplorationID: 5, DurationMs: 10},
		{ToolKey: tool, ExplorationID: 5, DurationMs: 20},
		{ToolKey: tool, ExplorationID: 5, DurationMs: 30, IsError: true},
		{ToolKey: tool, ExplorationID: 6, DurationMs: 1000},
	} {
		if err := d.InsertToolUsage(row); err != nil {
			t.Fatal(err)
		}
	}
	exp := int64(5)
	stats, err := d.ToolLatencyStats(&exp, tool)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	got := stats[0]
	if got.ToolKey != tool || got.Calls != 3 || got.Errors != 1 || got.P50Ms != 20 || got.P95Ms != 29 || got.MaxMs != 30 {
		t.Fatalf("stat = %+v, want calls=3 errors=1 p50=20 p95=29 max=30", got)
	}
	if all, err := d.ToolLatencyStats(nil, tool); err != nil || len(all) != 1 || all[0].Calls != 4 {
		t.Fatalf("unscoped stat = %+v err=%v", all, err)
	}
}
