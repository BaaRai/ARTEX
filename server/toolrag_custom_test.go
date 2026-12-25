package server

import (
	"database/sql"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Tool RAG never hides a custom tool that the operator enabled and bound, and
// never brings back one that is disabled or bound to another agent.
func TestToolRAGKeepsBoundCustomTools(t *testing.T) {
	pg := openToolsPG(t)
	wireTestToolCatalog(t, pg)
	oldAugment := agent.ToolAugment()
	t.Cleanup(func() { agent.SetToolAugment(oldAugment) })
	srv := &Server{m: &Manager{pg: pg}}
	wireAgentAugment(pg, t.TempDir(), srv.hostTools, ExecPrivilege{}, nil)

	for _, row := range []db.Tool{
		{Key: "zz_rag_bound", Enabled: true, Agents: []string{"worker"}},
		{Key: "zz_rag_disabled", Enabled: false, Agents: []string{"worker"}},
		{Key: "zz_rag_unbound", Enabled: true, Agents: []string{"planner"}},
	} {
		row.Kind, row.Description, row.Exec = "command", "Unrelated helper", json.RawMessage(`{}`)
		_ = pg.DeleteCustomTool(row.Key)
		if err := pg.CreateCustomTool(&row); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteCustomTool(row.Key) })
	}

	t.Setenv("ARTEX_TOOL_RAG_TOPK", "1")
	run := func(env string) map[string]actool.CoreTool {
		t.Setenv("ARTEX_TOOL_RAG", env)
		ctx := agent.WithToolQuery(t.Context(), "look up a CVE record")
		out, _, cleanup := agent.AugmentTools(ctx, "worker", agent.NewToolSet(nil, "").WorkerTools())
		cleanup()
		return names(out)
	}
	if off := run(""); off["zz_rag_bound"] == nil || off["network_access"] == nil {
		t.Fatal("without tool RAG the worker must have its whole list")
	}
	on := run("on")
	if on["network_access"] != nil {
		t.Fatal("the projection did not run: an unprotected built-in tool is still there")
	}
	if on["zz_rag_bound"] == nil {
		t.Error("tool RAG hid a custom tool")
	}
	if on["zz_rag_disabled"] != nil || on["zz_rag_unbound"] != nil {
		t.Error("tool RAG brought back a disabled or unbound custom tool")
	}

	// The custom tools load, then the catalog read of ToolResolve fails.
	closed, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	wireTools(&db.DB{DB: closed}, nil)
	on = run("on")
	if on["network_access"] != nil || on["zz_rag_bound"] == nil {
		t.Errorf("catalog failure: network_access=%t, custom tool=%t, want false, true",
			on["network_access"] != nil, on["zz_rag_bound"] != nil)
	}
}
