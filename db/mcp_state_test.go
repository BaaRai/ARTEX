package db

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
)

// An edited MCP server must not keep the old connection outcome or tool list:
// the card would show a stale "ok" for a server that no longer exists in that
// shape.
func TestResetMCPState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	d.Exec(`DELETE FROM mcp_servers WHERE name='t-reset'`)
	id, err := d.SaveMCP(&MCPServer{Name: "t-reset", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })

	if err := d.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveMCPTools(id, []MCPTool{{Name: "old_tool", Description: "stale"}}); err != nil {
		t.Fatal(err)
	}

	if err := d.ResetMCPState(id); err != nil {
		t.Fatal(err)
	}

	var ok sql.NullBool
	var at sql.NullTime
	if err := d.QueryRow(`SELECT last_connect_ok, last_connect_at FROM mcp_servers WHERE id=$1`, id).Scan(&ok, &at); err != nil {
		t.Fatal(err)
	}
	if ok.Valid || at.Valid {
		t.Fatalf("health not reset: ok=%v at=%v", ok, at)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM mcp_tools_cache WHERE server_id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("tool cache not cleared: %d rows", n)
	}
}

// ListMCP must attach each server's cached tool names (one query, not one per
// server), in tool-name order.
func TestListMCPAttachesCachedTools(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	d.Exec(`DELETE FROM mcp_servers WHERE name IN ('t-list-a','t-list-b')`)
	a, err := d.SaveMCP(&MCPServer{Name: "t-list-a", Transport: "http", URL: "http://127.0.0.1:1/a", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.SaveMCP(&MCPServer{Name: "t-list-b", Transport: "http", URL: "http://127.0.0.1:1/b", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id IN ($1,$2)`, a, b) })
	if err := d.SaveMCPTools(a, []MCPTool{{Name: "z_tool"}, {Name: "y_tool"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveMCPTools(b, []MCPTool{{Name: "x_tool", Description: "x", Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)}}); err != nil {
		t.Fatal(err)
	}

	list, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64][]string{}
	for _, m := range list {
		got[m.ID] = m.Tools
	}
	if want := []string{"y_tool", "z_tool"}; strings.Join(got[a], ",") != strings.Join(want, ",") {
		t.Fatalf("server a tools = %v, want %v", got[a], want)
	}
	if want := []string{"x_tool"}; strings.Join(got[b], ",") != strings.Join(want, ",") {
		t.Fatalf("server b tools = %v, want %v", got[b], want)
	}
	// The cached schema is served with the tool (the MCP page's schema viewer).
	detailed, err := d.MCPToolsDetailed(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(detailed) != 1 || !strings.Contains(string(detailed[0].Schema), `"properties"`) {
		t.Fatalf("detailed = %+v", detailed)
	}
}
