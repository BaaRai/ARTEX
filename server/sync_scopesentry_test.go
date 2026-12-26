package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/skill"
)

func TestSelectMCPByName(t *testing.T) {
	emptyEnv := json.RawMessage(`{"X-API-Key":""}`)
	keyEnv := json.RawMessage(`{"X-API-Key":"ssk_test_token"}`)

	t.Run("prefers configured enabled case-insensitive row over empty placeholder", func(t *testing.T) {
		placeholder := &db.MCPServer{ID: 1, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		configured := &db.MCPServer{ID: 2, Name: "scopesentry", Transport: "http", URL: "http://127.0.0.1:8082/mcp", Env: keyEnv, Enabled: true}
		got := selectMCPByName([]*db.MCPServer{placeholder, configured}, scopeSentryMCPName)
		if got != configured {
			t.Fatalf("got %+v, want configured lowercase row %+v", got, configured)
		}
	})

	t.Run("breaks ties in favor of exact name match", func(t *testing.T) {
		lower := &db.MCPServer{ID: 1, Name: "scopesentry", Transport: "http", URL: "http://a/mcp", Env: keyEnv, Enabled: true}
		exact := &db.MCPServer{ID: 2, Name: "ScopeSentry", Transport: "http", URL: "http://b/mcp", Env: keyEnv, Enabled: true}
		got := selectMCPByName([]*db.MCPServer{lower, exact}, scopeSentryMCPName)
		if got != exact {
			t.Fatalf("got %+v, want exact match %+v", got, exact)
		}
	})

	t.Run("prefers configured disabled row over unconfigured placeholder", func(t *testing.T) {
		placeholder := &db.MCPServer{ID: 1, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		configuredDisabled := &db.MCPServer{ID: 2, Name: "scopesentry", Transport: "http", URL: "http://127.0.0.1:8082/mcp", Env: keyEnv, Enabled: false}
		got := selectMCPByName([]*db.MCPServer{placeholder, configuredDisabled}, scopeSentryMCPName)
		if got != configuredDisabled {
			t.Fatalf("got %+v, want configured disabled row %+v", got, configuredDisabled)
		}
	})

	t.Run("returns seeded placeholder on fresh install", func(t *testing.T) {
		other := &db.MCPServer{ID: 1, Name: "browser", Transport: "stdio", Enabled: true}
		placeholder := &db.MCPServer{ID: 2, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		got := selectMCPByName([]*db.MCPServer{other, placeholder}, scopeSentryMCPName)
		if got != placeholder {
			t.Fatalf("got %+v, want seeded placeholder %+v", got, placeholder)
		}
	})

	t.Run("returns nil when no matching server exists", func(t *testing.T) {
		other := &db.MCPServer{ID: 1, Name: "browser", Transport: "stdio", Enabled: true}
		if got := selectMCPByName([]*db.MCPServer{other}, scopeSentryMCPName); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
	})
}

func TestMCPGateKeyAndScopeSentrySkillAlignment(t *testing.T) {
	if mcpGateKey("ScopeSentry") != mcpGateKey("scopesentry") {
		t.Fatalf("expected case-insensitive mcpGateKey match, got %q vs %q", mcpGateKey("ScopeSentry"), mcpGateKey("scopesentry"))
	}
	if mcpGateKey("  ScopeSentry \t ") != "scopesentry" {
		t.Fatalf("unexpected trimmed mcpGateKey: %q", mcpGateKey("  ScopeSentry \t "))
	}

	reg, err := skill.LoadDir(filepath.Join("..", "skills", "scopesentry"))
	if err != nil {
		t.Fatalf("load scopesentry skill dir: %v", err)
	}
	s, ok := reg.Get("scopesentry")
	if !ok {
		t.Fatalf("expected scopesentry skill to be loaded")
	}
	if len(s.MCPs) != 1 || s.MCPs[0] != scopeSentryMCPName {
		t.Fatalf("scopesentry skill mcps = %v, want [%q]", s.MCPs, scopeSentryMCPName)
	}
}

// A project target the scope parser rejects must be reported to the operator,
// and the valid targets of the same project must still be stored.
func TestSyncSSRunReportsRejectedProjectTargets(t *testing.T) {
	skipWithoutDSN(t)
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })

	const company = "scopesentry rejected targets"
	var target strings.Builder
	target.WriteString("rejected-targets.example\n")
	for i := range maxScopeWarnings + 2 {
		fmt.Fprintf(&target, "10.0.%d.1-10.0.%d.254\n", i, i)
	}
	project, _ := json.Marshal(map[string]string{"name": company, "target": target.String()})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-11-25"}
		case "tools/call":
			text := `{"list":[]}`
			if req.Params.Name == "get_project" {
				text = string(project)
			}
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}
		default:
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)

	s := &Server{m: m}
	row, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		t.Fatal(err)
	}
	if row == nil {
		row = &db.MCPServer{Name: scopeSentryMCPName, Transport: "http"}
	}
	before := *row
	row.URL, row.Enabled, row.Env = srv.URL, true, json.RawMessage(`{"X-API-Key":"test"}`)
	id, err := m.pg.SaveMCP(row)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if before.ID == 0 {
			_ = m.pg.DeleteMCP(id)
		} else {
			_, _ = m.pg.SaveMCP(&before)
		}
		_, _ = m.pg.Exec(`DELETE FROM companies WHERE name=$1`, company)
	})

	rec := httptest.NewRecorder()
	s.syncSSRun(rec, httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/sync",
		strings.NewReader(`{"dimension":"project","targets":["p1"],"asset_types":["subdomain"],"create_company":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		Warnings []string `json:"warnings"`
		Errors   []string `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Errors) != 0 || len(out.Warnings) != maxScopeWarnings+1 {
		t.Fatalf("got %d warnings and errors %v, want %d warnings: %v", len(out.Warnings), out.Errors, maxScopeWarnings+1, out.Warnings)
	}
	if !strings.Contains(out.Warnings[0], company) || !strings.Contains(out.Warnings[0], "10.0.0.1-10.0.0.254") {
		t.Errorf("warning %q does not name the company and the rejected target", out.Warnings[0])
	}
	if last := out.Warnings[maxScopeWarnings]; !strings.Contains(last, "2 more") {
		t.Errorf("last warning %q does not count the targets left out", last)
	}
	var stored int
	if err := m.pg.QueryRow(`SELECT count(*) FROM company_scope s JOIN companies c ON c.id=s.company_id
WHERE c.name=$1 AND s.domain='rejected-targets.example'`, company).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 1 {
		t.Errorf("valid target stored %d times, want 1", stored)
	}
}
