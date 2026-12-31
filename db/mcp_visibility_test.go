package db

import (
	"slices"
	"testing"
)

// agentSeesMCP reports whether the agent key can see the MCP server id.
func agentSeesMCP(t *testing.T, d *DB, key string, serverID int64) bool {
	t.Helper()
	var agentID int64
	if err := d.QueryRow(`SELECT id FROM agents WHERE key=$1`, key).Scan(&agentID); err != nil {
		t.Fatalf("agent %s: %v", key, err)
	}
	ids, err := d.AgentVisible(agentID, "mcp")
	if err != nil {
		t.Fatalf("agent %s visible mcp: %v", key, err)
	}
	return slices.Contains(ids, serverID)
}

// resetMCPClears drops the one-time seed marker for both shipped servers, so a
// test exercises the seed itself instead of whatever panel state the database is
// already in.
func resetMCPClears(t *testing.T, d *DB) {
	t.Helper()
	for _, name := range []string{"osv-intel", "passive-recon"} {
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, "mcp_seed_"+name); err != nil {
			t.Fatalf("clear mcp seed marker for %s: %v", name, err)
		}
	}
}

// TestBuiltinMCPVisibilitySeeded pins that the two shipped task-scoped MCP servers
// are reachable by the engagement agents on a fresh database. That is what makes
// the images install.sh and update.sh build usable without an operator creating
// the server row and the grant by hand in the panel.
//
// Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestBuiltinMCPVisibilitySeeded(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	resetMCPClears(t, d)
	if err := d.seedBuiltinMCPVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, name := range []string{"osv-intel", "passive-recon"} {
		var serverID int64
		var enabled bool
		if err := d.QueryRow(`SELECT id, enabled FROM mcp_servers WHERE name=$1`, name).Scan(&serverID, &enabled); err != nil {
			t.Fatalf("mcp server %s: %v", name, err)
		}
		if !enabled {
			t.Errorf("mcp server %s is seeded disabled", name)
		}
		for _, key := range []string{"pentest", "worker"} {
			if !agentSeesMCP(t, d, key, serverID) {
				t.Errorf("agent %s cannot see mcp server %s", key, name)
			}
		}
	}
}

// TestBuiltinMCPVisibilityRevokeSticks pins the marker: ToggleVisibility deletes a
// row when an operator turns a server off, so without a one-time marker the seed
// would treat "revoked" as "never granted" and hand the grant back on every
// restart.
func TestBuiltinMCPVisibilityRevokeSticks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	resetMCPClears(t, d)
	if err := d.seedBuiltinMCPVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var serverID int64
	if err := d.QueryRow(`SELECT id FROM mcp_servers WHERE name='osv-intel'`).Scan(&serverID); err != nil {
		t.Fatalf("osv-intel id: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, serverID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := d.seedBuiltinMCPVisibility(); err != nil {
		t.Fatalf("reseed: %v", err)
	}
	for _, key := range []string{"pentest", "worker"} {
		if agentSeesMCP(t, d, key, serverID) {
			t.Errorf("agent %s got the revoked osv-intel grant back on restart", key)
		}
	}
	// Leave the database as the seed would have it for the rest of the suite.
	resetMCPClears(t, d)
	if err := d.seedBuiltinMCPVisibility(); err != nil {
		t.Fatalf("restore seed: %v", err)
	}
}
