package db

import (
	"database/sql"
	"errors"
	"testing"
)

// hostedMCPFixture puts a hosted MCP preset's row and marker back as they were
// when the test ends. The function it returns removes both, as on a first start.
func hostedMCPFixture(t *testing.T, d *DB, name, seededSetting string) (reset func(t *testing.T)) {
	t.Helper()
	origSetting, origHad, err := d.GetSetting(seededSetting)
	if err != nil {
		t.Fatal(err)
	}
	// Snapshot the row as stored (id, encrypted env, timestamps) and its tool
	// cache, so a run against a configured database gives back exactly what was
	// there, including the row's absence.
	var origRow, origTools sql.NullString
	if err := d.QueryRow(`SELECT row_to_json(m)::text FROM mcp_servers m WHERE name=$1`, name).Scan(&origRow); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if origRow.Valid {
		if err := d.QueryRow(`SELECT json_agg(c)::text FROM mcp_tools_cache c
JOIN mcp_servers m ON m.id = c.server_id WHERE m.name=$1`, name).Scan(&origTools); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name=$1`, name)
		if origRow.Valid {
			cleanupExec(t, d, `INSERT INTO mcp_servers SELECT * FROM json_populate_record(NULL::mcp_servers, $1::json)`, origRow.String)
		}
		if origTools.Valid {
			cleanupExec(t, d, `INSERT INTO mcp_tools_cache SELECT * FROM json_populate_recordset(NULL::mcp_tools_cache, $1::json)`, origTools.String)
		}
		if origHad {
			cleanupErr(t, "restore setting", d.SetSetting(seededSetting, origSetting))
		} else {
			cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, seededSetting)
		}
	})

	return func(t *testing.T) {
		t.Helper()
		cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name=$1`, name)
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, seededSetting)
	}
}

func TestSeedAnubisrouterMCP(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	reset := hostedMCPFixture(t, d, anubisrouterMCPName, anubisrouterMCPSeededSetting)
	reset(t)
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	transport, rawURL, env, enabled, found := readHostedMCP(t, d, "anubisrouter")
	if !found {
		t.Fatal("anubisrouter mcp row not seeded")
	}
	if enabled {
		t.Fatal("anubisrouter mcp must be disabled by default")
	}
	if transport != "http" || rawURL != "https://api.anubisrouter.com/mcp" {
		t.Fatalf("got %s %q, want http https://api.anubisrouter.com/mcp", transport, rawURL)
	}
	if len(env) != 1 || env["Authorization"] != "" {
		t.Fatalf("env=%v, want only an empty Authorization header", env)
	}
}
