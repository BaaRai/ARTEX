//go:build unix

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// pagedMCP is a Streamable HTTP MCP server whose tools/list has two pages. While failPage2 is set,
// the second page answers with a JSON-RPC error.
type pagedMCP struct {
	srv       *httptest.Server
	failPage2 atomic.Bool
}

func newPagedMCP(t *testing.T, first, second []string) *pagedMCP {
	t.Helper()
	p := &pagedMCP{}
	list := func(names []string, next string) string {
		var tools []string
		for _, n := range names {
			tools = append(tools, fmt.Sprintf(`{"name":%q,"description":"d","inputSchema":{"type":"object"}}`, n))
		}
		out := `{"tools":[` + strings.Join(tools, ",") + `]`
		if next != "" {
			out += fmt.Sprintf(`,"nextCursor":%q`, next)
		}
		return out + `}`
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
		case "tools/list":
			switch {
			case req.Params.Cursor == "":
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, list(first, "page2"))
			case p.failPage2.Load():
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32603,"message":"page 2 unavailable"}}`, req.ID)
			default:
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, list(second, ""))
			}
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func openPagingDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

// Discovery publishes the complete two-page catalog; a failing refresh keeps the previous complete
// snapshot in the cache and exposes the error in the server's health.
func TestDiscoverCachesEveryPageAndKeepsSnapshotOnFailure(t *testing.T) {
	pg := openPagingDB(t)
	p := newPagedMCP(t, []string{"a1", "a2"}, []string{"b1"})
	id, err := pg.SaveMCP(&db.MCPServer{Name: uniq("paged"), Transport: "http", URL: p.srv.URL, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	row := func() *db.MCPServer {
		all, _ := pg.ListMCP()
		for _, m := range all {
			if m.ID == id {
				return m
			}
		}
		t.Fatal("server row missing")
		return nil
	}
	s := &Server{m: &Manager{pg: pg}}

	if err := s.discoverAndCacheMCP(context.Background(), row()); err != nil {
		t.Fatal(err)
	}
	if got := len(row().Tools); got != 3 {
		t.Fatalf("cached tools = %v, want all 3 across both pages", row().Tools)
	}

	// page 2 now fails: the refresh errors, the cache keeps all three, health shows the error
	p.failPage2.Store(true)
	if err := s.discoverAndCacheMCP(context.Background(), row()); err == nil {
		t.Fatal("expected the refresh to fail")
	}
	m := row()
	if len(m.Tools) != 3 {
		t.Fatalf("previous complete snapshot lost: %v", m.Tools)
	}
	if m.LastConnectOK == nil || *m.LastConnectOK || m.LastConnectErr == nil || !strings.Contains(*m.LastConnectErr, "page 2") {
		t.Fatalf("refresh error not exposed: ok=%v err=%v", m.LastConnectOK, m.LastConnectErr)
	}
}

// Agent assembly sees the tools of every page, and the skill gate treats both pages alike: a
// directly visible server's tools are global, a skill-gated server's are deferred behind the skill.
func TestAssemblyExposesEveryPageAndHonorsSkillGate(t *testing.T) {
	pg := openPagingDB(t)
	activateEnforcedTree(t)
	direct := newPagedMCP(t, []string{"d1"}, []string{"d2"})
	gated := newPagedMCP(t, []string{"g1"}, []string{"g2"})
	directName, gatedName := uniq("pgdirect"), uniq("pggated")
	directID, err := pg.SaveMCP(&db.MCPServer{Name: directName, Transport: "http", URL: direct.srv.URL, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	gatedID, err := pg.SaveMCP(&db.MCPServer{Name: gatedName, Transport: "http", URL: gated.srv.URL, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(directID); _ = pg.DeleteMCP(gatedID) })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}
	origSkills, _ := pg.AgentSkillNames(ag.ID)
	origMCP, _ := pg.AgentVisible(ag.ID, "mcp")
	t.Cleanup(func() {
		_ = pg.SetAgentSkillVisibility(ag.ID, origSkills)
		_ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCP)
	})
	if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", []int64{directID}); err != nil {
		t.Fatal(err)
	}
	skillDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(skillDir, "pg-skill"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := fmt.Sprintf("---\nname: pg-skill\ndescription: x\nmcps: %s\n---\nx", gatedName)
	if err := os.WriteFile(filepath.Join(skillDir, "pg-skill", "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentSkillVisibility(ag.ID, []string{"pg-skill"}); err != nil {
		t.Fatal(err)
	}
	oldRoot := sandbox.SkillSnapshotRoot
	sandbox.SkillSnapshotRoot = t.TempDir()
	t.Cleanup(func() { sandbox.SkillSnapshotRoot = oldRoot })
	t.Cleanup(func() { agent.SetToolAugment(nil) })
	wireAgentAugment(pg, skillDir, nil)

	extra, def, cleanup := agent.ToolAugment()(context.Background(), "planner")
	defer cleanup()
	has := func(names []string, suffix string) bool {
		for _, n := range names {
			if strings.HasSuffix(n, "__"+suffix) && (strings.Contains(n, directName) || strings.Contains(n, gatedName)) {
				return true
			}
		}
		return false
	}
	var extraNames []string
	for _, x := range extra {
		extraNames = append(extraNames, x.Name())
	}
	for _, n := range []string{"d1", "d2", "g1", "g2"} {
		if !has(extraNames, n) {
			t.Errorf("tool %s (from page 1 or 2) is missing from the agent's tools: %v", n, extraNames)
		}
		if !has(def.Deferred, n) {
			t.Errorf("tool %s is not part of the deferred catalog: %v", n, def.Deferred)
		}
	}
	for _, n := range []string{"d1", "d2"} {
		if !has(def.GlobalNames, n) {
			t.Errorf("directly visible tool %s is not global: %v", n, def.GlobalNames)
		}
	}
	for _, n := range []string{"g1", "g2"} {
		if has(def.GlobalNames, n) {
			t.Errorf("skill-gated tool %s leaked into the global set", n)
		}
	}
}
