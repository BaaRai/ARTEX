package db

import "testing"

// A per-tool MCP override is an operator decision stored in the same
// agent_visibility row shape as the server-level switch (mcp_tool_name
// dimension): toggling the server off/on or bulk-writing an agent's MCP list
// must not wipe it (F1).
func TestMCPToolVisibilitySurvivesServerToggle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered first so it runs LAST: the fixture cleanup below needs the
	// connection still open.
	t.Cleanup(func() { _ = d.Close() })
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name='t-tool-vis'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-tool-vis", Transport: "stdio", Command: "x", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteMCP(mid)
		_, _ = d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp'`, ag.ID)
	})
	_, _ = d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp'`, ag.ID)

	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleMCPToolVisibility(ag.ID, mid, "dangerous_tool", false); err != nil {
		t.Fatal(err)
	}
	// Server-level off/on keeps the tool override.
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	overrides, err := d.MCPToolVisibility(ag.ID, mid)
	if err != nil || overrides["dangerous_tool"] != false || len(overrides) != 1 {
		t.Fatalf("overrides after server toggle = %+v err=%v", overrides, err)
	}
	// The agent-side bulk write is scoped to the server-level rows.
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", nil); err != nil {
		t.Fatal(err)
	}
	if o, _ := d.MCPToolVisibility(ag.ID, mid); len(o) != 1 {
		t.Fatalf("bulk write wiped the tool overrides: %+v", o)
	}
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", []int64{mid}); err != nil {
		t.Fatal(err)
	}
	// An explicit re-enable is remembered as true, not as a missing row.
	if err := d.ToggleMCPToolVisibility(ag.ID, mid, "dangerous_tool", true); err != nil {
		t.Fatal(err)
	}
	if o, _ := d.MCPToolVisibility(ag.ID, mid); o["dangerous_tool"] != true {
		t.Fatalf("re-enable not stored: %+v", o)
	}
	list, err := d.ListMCPToolOverrides(mid)
	if err != nil || len(list) != 1 || list[0].AgentID != ag.ID || !list[0].Enabled {
		t.Fatalf("list overrides = %+v err=%v", list, err)
	}
	// A per-tool override never grants server visibility by itself: turning the
	// server off hides it from the agent even though the enabled override row
	// stays (the server toggle must not be bypassed by leftover tool rows).
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatal(err)
	}
	ids, err := d.AgentVisible(ag.ID, "mcp")
	if err != nil {
		t.Fatalf("AgentVisible: %v", err)
	}
	if containsID(ids, mid) {
		t.Fatalf("an enabled per-tool override kept the disabled server visible: %v", ids)
	}
	ids, err = d.ResourceAgents("mcp", mid)
	if err != nil {
		t.Fatalf("ResourceAgents: %v", err)
	}
	if containsID(ids, ag.ID) {
		t.Fatalf("an enabled per-tool override kept the agent on the disabled server: %v", ids)
	}
	if o, _ := d.MCPToolVisibility(ag.ID, mid); o["dangerous_tool"] != true {
		t.Fatalf("the server toggle wiped the tool override: %+v", o)
	}
}

func containsID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
