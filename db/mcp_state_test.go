package db

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"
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

// SaveMCPAtResetting clears cached state in the same transaction as the save
// only when the revision matches and reset is requested; a stale revision
// changes neither the row nor its cached health/tools.
func TestSaveMCPAtResetting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	d.Exec(`DELETE FROM mcp_servers WHERE name LIKE 't-resetting%'`)
	id, err := d.SaveMCP(&MCPServer{Name: "t-resetting", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	if err := d.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveMCPTools(id, []MCPTool{{Name: "kept"}}); err != nil {
		t.Fatal(err)
	}
	var rev time.Time
	if err := d.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1`, id).Scan(&rev); err != nil {
		t.Fatal(err)
	}

	state := func(t *testing.T, wantOK bool, wantTools int) {
		t.Helper()
		var ok sql.NullBool
		if err := d.QueryRow(`SELECT last_connect_ok FROM mcp_servers WHERE id=$1`, id).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok.Valid != wantOK || (wantOK && !ok.Bool) {
			t.Fatalf("last_connect_ok = %+v, want valid=%v true=%v", ok, wantOK, wantOK)
		}
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM mcp_tools_cache WHERE server_id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != wantTools {
			t.Fatalf("cached tools = %d, want %d", n, wantTools)
		}
	}

	// A stale revision must not update the row or reset its cached state.
	applied, err := d.SaveMCPAtResetting(&MCPServer{ID: id, Name: "t-resetting", Transport: "http", URL: "http://127.0.0.1:2/mcp", Enabled: true}, rev.Add(-time.Hour), true)
	if err != nil || applied {
		t.Fatalf("stale revision: applied=%v err=%v, want a skipped write", applied, err)
	}
	state(t, true, 1)

	// A matching revision with reset=false keeps the cached state.
	if applied, err := d.SaveMCPAtResetting(&MCPServer{ID: id, Name: "t-resetting-renamed", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: false}, rev, false); err != nil || !applied {
		t.Fatalf("matching revision without reset: applied=%v err=%v", applied, err)
	}
	state(t, true, 1)

	var rev2 time.Time
	if err := d.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1`, id).Scan(&rev2); err != nil {
		t.Fatal(err)
	}
	if rev2.Equal(rev) {
		t.Fatalf("configuration edit did not advance revision: %v", rev2)
	}
	// A matching revision with reset=true clears health and tools atomically.
	if applied, err := d.SaveMCPAtResetting(&MCPServer{ID: id, Name: "t-resetting-renamed", Transport: "http", URL: "http://127.0.0.1:2/mcp", Enabled: true}, rev2, true); err != nil || !applied {
		t.Fatalf("matching revision with reset: applied=%v err=%v", applied, err)
	}
	state(t, false, 0)
}

// A health-only update must not advance the configuration revision the
// discovery fence compares; a configuration edit still does.
func TestMCPHealthUpdateKeepsConfigRevision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	d.Exec(`DELETE FROM mcp_servers WHERE name='t-rev'`)
	id, err := d.SaveMCP(&MCPServer{Name: "t-rev", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	var rev time.Time
	if err := d.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1`, id).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := d.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1`, id).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(rev) {
		t.Fatalf("health update advanced the config revision: %v -> %v", rev, after)
	}
	// The discovery publication fence still accepts the pre-health revision.
	applied, err := d.PublishMCPDiscovery(id, rev, []MCPTool{{Name: "t"}})
	if err != nil || !applied {
		t.Fatalf("PublishMCPDiscovery after a health update: applied=%v err=%v", applied, err)
	}
	// A configuration edit advances it and invalidates the old revision.
	if _, err := d.SaveMCP(&MCPServer{ID: id, Name: "t-rev", Transport: "http", URL: "http://127.0.0.1:2/mcp", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	applied, err = d.PublishMCPDiscovery(id, rev, []MCPTool{{Name: "t2"}})
	if err != nil {
		t.Fatal(err)
	}
	if applied {
		t.Fatal("a configuration edit did not invalidate the old revision")
	}
}

// A cache write fenced on a stale configuration revision is skipped: a late
// assembly result for an old endpoint must not overwrite the new one's cache.
func TestSaveMCPToolsAtFencesOnRevision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	d.Exec(`DELETE FROM mcp_servers WHERE name='t-fence'`)
	id, err := d.SaveMCP(&MCPServer{Name: "t-fence", Transport: "http", URL: "http://127.0.0.1:1/a", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	var rev time.Time
	if err := d.QueryRow(`SELECT updated_at FROM mcp_servers WHERE id=$1`, id).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	if applied, err := d.SaveMCPToolsAt(id, rev, []MCPTool{{Name: "kept"}}); err != nil || !applied {
		t.Fatalf("matching revision: applied=%v err=%v", applied, err)
	}
	if _, err := d.SaveMCP(&MCPServer{ID: id, Name: "t-fence", Transport: "http", URL: "http://127.0.0.1:2/a", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if applied, err := d.SaveMCPToolsAt(id, rev, []MCPTool{{Name: "stale"}}); err != nil || applied {
		t.Fatalf("stale revision: applied=%v err=%v, want a skipped write", applied, err)
	}
	names, err := d.MCPToolNames(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "kept" {
		t.Fatalf("cache after the stale write = %v, want the kept tool", names)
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
