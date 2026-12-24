package db

import "testing"

// Tool call ids come from the model provider and are not always unique: some
// restart at call_0 in every conversation. A call must pair with its own result,
// not with every result that reuses the id.
func TestToolResultPairingWithReusedToolUseIDs(t *testing.T) {
	d, err := Open(scratchDSN(t, "tool_pairing"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Two tasks, and two workers inside the first, all using the id call_0.
	expOf := map[string]int64{}
	for _, c := range []struct{ task, worker, in, out string }{
		{"a", "w1", "in-a1", "out-a1"},
		{"a", "w2", "in-a2", "out-a2"},
		{"b", "w1", "in-b1", "out-b1"},
	} {
		if expOf[c.task] == 0 {
			task, err := d.CreateTask(c.task, "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			expOf[c.task] = task.ExplorationID
		}
		store := d.Exploration(expOf[c.task])
		for _, a := range []Activity{
			{Worker: c.worker, Kind: "tool_use", Tool: "Bash", ToolUseID: "call_0", Detail: c.in},
			{Worker: c.worker, Kind: "tool_result", Tool: "Bash", ToolUseID: "call_0", Detail: c.out},
		} {
			if _, err := store.AppendActivity(a); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(what, in, out string) {
		t.Helper()
		if "out"+in[2:] != out {
			t.Errorf("%s: input %q paired with output %q", what, in, out)
		}
	}

	commands, total, err := d.ListCommands(nil, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(commands) != 3 {
		t.Errorf("ListCommands = %d rows, total %d, want 3 and 3", len(commands), total)
	}
	for _, c := range commands {
		check("ListCommands", c.Command, c.Output)
	}

	stats, err := d.ToolStats(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Total != 3 {
		t.Errorf("ToolStats = %+v, want Bash total 3", stats)
	}

	events, err := d.NewToolCallsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Errorf("NewToolCallsSince = %d events, want 3", len(events))
	}
	for _, e := range events {
		check("NewToolCallsSince", e.ToolInput, e.ToolOutput)
	}
}

// A call whose write failed is replayed from activity_outbox after its result
// was stored. The pair still belongs together.
func TestToolResultPairingAfterOutboxReplay(t *testing.T) {
	d, err := Open(scratchDSN(t, "tool_pairing_replay"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("replay", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	for _, a := range []Activity{
		{Worker: "w1", Kind: "tool_result", Tool: "Bash", ToolUseID: "call_0", Detail: "out-1", IsError: true},
		{Worker: "w1", Kind: "tool_use", Tool: "Bash", ToolUseID: "call_0", Detail: "in-1"},
		// The id is used again; this call is still running.
		{Worker: "w1", Kind: "tool_use", Tool: "Bash", ToolUseID: "call_1", Detail: "in-2"},
		{Worker: "w1", Kind: "tool_result", Tool: "Bash", ToolUseID: "call_1", Detail: "out-2"},
		{Worker: "w1", Kind: "tool_use", Tool: "Bash", ToolUseID: "call_1", Detail: "in-3"},
	} {
		if _, err := store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}

	commands, _, err := d.ListCommands(nil, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range commands {
		got[c.Command] = c.Output
	}
	if len(commands) != 3 || got["in-1"] != "out-1" || got["in-2"] != "out-2" || got["in-3"] != "" {
		t.Errorf("ListCommands pairs = %v", got)
	}
	stats, err := d.ToolStats(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Total != 3 || stats[0].Errors != 1 {
		t.Errorf("ToolStats = %+v, want Bash total 3 with 1 error", stats)
	}
	events, err := d.NewToolCallsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].ToolInput != "in-1" || events[1].ToolInput != "in-2" {
		t.Errorf("NewToolCallsSince = %+v", events)
	}
}
