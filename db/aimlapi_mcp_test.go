package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func readHostedMCP(t *testing.T, d *DB, name string) (transport, rawURL string, env map[string]string, enabled bool, found bool) {
	t.Helper()
	var envRaw []byte
	err := d.QueryRow(`SELECT transport, COALESCE(url,''), env, enabled FROM mcp_servers WHERE name=$1`, name).
		Scan(&transport, &rawURL, &envRaw, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envRaw, &env); err != nil {
		t.Fatal(err)
	}
	return transport, rawURL, env, enabled, true
}

func TestSeedAimlapiMCP(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	reset := hostedMCPFixture(t, d, aimlapiMCPName, aimlapiMCPSeededSetting)

	t.Run("seeded disabled with exact host and no key", func(t *testing.T) {
		reset(t)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		transport, rawURL, env, enabled, found := readHostedMCP(t, d, aimlapiMCPName)
		if !found {
			t.Fatal("aimlapi mcp row not seeded")
		}
		if enabled {
			t.Fatal("aimlapi mcp must be disabled by default")
		}
		if transport != "http" {
			t.Fatalf("transport=%q, want http", transport)
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "https" || u.Host != "mcp.aimlapi.com" || u.Path != "/mcp" {
			t.Fatalf("url=%q, want https://mcp.aimlapi.com/mcp", rawURL)
		}
		if len(env) != 1 || env["Authorization"] != "" {
			t.Fatalf("env=%v, want only an empty Authorization header", env)
		}
	})

	t.Run("user edits kept", func(t *testing.T) {
		reset(t)
		if _, err := d.Exec(`INSERT INTO mcp_servers(name, transport, url, env, enabled)
VALUES ($1, 'sse', 'https://example.test/sse', '{"X":"y"}', true)`, aimlapiMCPName); err != nil {
			t.Fatal(err)
		}
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		transport, rawURL, env, enabled, _ := readHostedMCP(t, d, aimlapiMCPName)
		if transport != "sse" || rawURL != "https://example.test/sse" || env["X"] != "y" || !enabled {
			t.Fatalf("user row clobbered: %q %q %v %v", transport, rawURL, env, enabled)
		}
	})

	t.Run("deleted preset not re-added", func(t *testing.T) {
		reset(t)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name=$1`, aimlapiMCPName)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, found := readHostedMCP(t, d, aimlapiMCPName); found {
			t.Fatal("deleted aimlapi mcp row came back")
		}
	})

	t.Run("failed marker write rolls back the row", func(t *testing.T) {
		reset(t)
		if _, err := d.Exec(`
CREATE OR REPLACE FUNCTION test_reject_aimlapi_marker() RETURNS trigger AS $$
BEGIN
	IF NEW.key = 'aimlapi_mcp_seeded_v1' THEN RAISE EXCEPTION 'marker write rejected'; END IF;
	RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER test_reject_aimlapi_marker BEFORE INSERT OR UPDATE ON settings
FOR EACH ROW EXECUTE FUNCTION test_reject_aimlapi_marker();`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupExec(t, d, `DROP TRIGGER IF EXISTS test_reject_aimlapi_marker ON settings`)
			cleanupExec(t, d, `DROP FUNCTION IF EXISTS test_reject_aimlapi_marker()`)
		})
		if err := d.seedAimlapiMCP(); err == nil || !strings.Contains(err.Error(), "write marker") {
			t.Fatalf("err=%v, want the marker write error", err)
		}
		if _, _, _, _, found := readHostedMCP(t, d, aimlapiMCPName); found {
			t.Fatal("preset row left behind without its marker")
		}
	})
}

func TestSeedAimlapiMCPMarkerReadError(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.Close()
	err = (&DB{DB: sqlDB}).seedAimlapiMCP()
	if err == nil || !strings.Contains(err.Error(), "read marker") {
		t.Fatalf("err=%v, want the marker read error before any insert", err)
	}
}
