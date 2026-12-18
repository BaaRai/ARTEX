package db

import (
	"database/sql"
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
