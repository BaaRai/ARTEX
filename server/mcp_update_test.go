package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An omitted env normalizes to the stored empty object for comparison, so a
// save that did not touch the connection keeps cached tools and health.
func TestSameMCPConnectionConfigOmittedEnv(t *testing.T) {
	stored := &db.MCPServer{Name: "t", Transport: "http", URL: "http://127.0.0.1:1/mcp",
		Args: json.RawMessage(`["a"]`), Env: json.RawMessage(`{}`)}
	omitted := &db.MCPServer{Name: "t", Transport: "http", URL: "http://127.0.0.1:1/mcp",
		Args: json.RawMessage(`["a"]`)}
	if !sameMCPConnectionConfig(stored, omitted) {
		t.Fatal("omitted env should compare equal to stored {}")
	}
	if sameMCPConnectionConfig(stored, &db.MCPServer{Name: "t", Transport: "http", URL: "http://127.0.0.1:1/mcp",
		Args: json.RawMessage(`["a"]`), Env: json.RawMessage(`{"A":"1"}`)}) {
		t.Fatal("non-empty env should differ from stored {}")
	}
	reordered := &db.MCPServer{Name: "t", Transport: "http", URL: "http://127.0.0.1:1/mcp",
		Args: json.RawMessage(`["a"]`), Env: json.RawMessage(`{"A":"1","B":"2"}`)}
	storedOrder := &db.MCPServer{Name: "t", Transport: "http", URL: "http://127.0.0.1:1/mcp",
		Args: json.RawMessage(`["a"]`), Env: json.RawMessage(`{"B":"2", "A":"1"}`)}
	if !sameMCPConnectionConfig(storedOrder, reordered) {
		t.Fatal("env with the same keys in another order should compare equal")
	}
}

// Omitting env in update_mcp keeps the stored env (and the cached tools and
// health for an otherwise unchanged connection); an explicit empty env clears
// it and resets the cached state.
func TestToolUpdateMCPOmitsEnvPreservesStoredEnvAndCache(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	id, err := pg.SaveMCP(&db.MCPServer{Name: "t-tool-update-env", Transport: "http",
		URL: "http://127.0.0.1:1/mcp", Env: json.RawMessage(`{"X-API-Key":"stored-secret"}`),
		Enabled: true, TimeoutSeconds: 45})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := pg.SaveMCPTools(id, []db.MCPTool{{Name: "cached"}}); err != nil {
		t.Fatal(err)
	}

	call := func(body string) {
		t.Helper()
		res, err := s.toolUpdateMCP().Call(context.Background(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Fatalf("update_mcp failed: %s", res.Flatten())
		}
	}
	find := func() *db.MCPServer {
		t.Helper()
		all, err := pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range all {
			if m.ID == id {
				return m
			}
		}
		t.Fatal("updated MCP not found")
		return nil
	}

	// Rename with env and other fields omitted: env, timeout and cache survive.
	call(fmt.Sprintf(`{"id":%d,"name":"t-tool-update-env-2","transport":"http","url":"http://127.0.0.1:1/mcp","enabled":true}`, id))
	m := find()
	if m.Name != "t-tool-update-env-2" || !strings.Contains(string(m.Env), "stored-secret") {
		t.Fatalf("omitted env was not preserved: name=%q env=%s", m.Name, m.Env)
	}
	if m.TimeoutSeconds != 45 {
		t.Fatalf("omitted timeout = %d, want stored 45", m.TimeoutSeconds)
	}
	if m.LastConnectOK == nil || !*m.LastConnectOK || len(m.Tools) != 1 || m.Tools[0] != "cached" {
		t.Fatalf("unchanged connection lost cached state: ok=%v tools=%v", m.LastConnectOK, m.Tools)
	}

	// An explicit empty env changes the connection and resets cached state.
	call(fmt.Sprintf(`{"id":%d,"name":"t-tool-update-env-2","transport":"http","url":"http://127.0.0.1:1/mcp","enabled":true,"env":{}}`, id))
	m = find()
	if strings.TrimSpace(string(m.Env)) != `{}` {
		t.Fatalf("explicit empty env = %s, want {}", m.Env)
	}
	if m.LastConnectOK != nil || m.LastConnectAt != nil || len(m.Tools) != 0 {
		t.Fatalf("connection change kept cached state: ok=%v at=%v tools=%v", m.LastConnectOK, m.LastConnectAt, m.Tools)
	}
}

// An HTTP save that omits env on a server with no headers still compares as
// unchanged (omitted env == stored {}) and keeps cached tools/health; a real
// URL change clears them.
func TestPgSaveMCPOmittedEnvKeepsCache(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	id, err := pg.SaveMCP(&db.MCPServer{Name: "t-pg-save-env", Transport: "http",
		URL: "http://127.0.0.1:1/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := pg.SaveMCPTools(id, []db.MCPTool{{Name: "cached"}}); err != nil {
		t.Fatal(err)
	}
	post := func(url string) *db.MCPServer {
		t.Helper()
		body := fmt.Sprintf(`{"id":%d,"name":"t-pg-save-env","transport":"http","url":%q,"enabled":true}`, id, url)
		if resp := request("POST", "/api/mcp", body); resp.Code != 200 {
			t.Fatalf("POST /api/mcp: HTTP %d %s", resp.Code, resp.Body.String())
		}
		all, err := pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range all {
			if m.ID == id {
				return m
			}
		}
		t.Fatal("saved MCP not found")
		return nil
	}
	m := post("http://127.0.0.1:1/mcp")
	// A reset clears health to NULL and drops cached tools. A concurrent
	// discovery can also rewrite health, so don't require the ok value.
	if m.LastConnectOK == nil || len(m.Tools) != 1 || m.Tools[0] != "cached" {
		t.Fatalf("omitted env lost cached state: ok=%v tools=%v", m.LastConnectOK, m.Tools)
	}
	m = post("http://127.0.0.1:2/mcp")
	if m.URL != "http://127.0.0.1:2/mcp" {
		t.Fatalf("url not updated: %q", m.URL)
	}
	if m.LastConnectOK != nil || m.LastConnectAt != nil || len(m.Tools) != 0 {
		t.Fatalf("connection change kept cached state: ok=%v at=%v tools=%v", m.LastConnectOK, m.LastConnectAt, m.Tools)
	}
}
