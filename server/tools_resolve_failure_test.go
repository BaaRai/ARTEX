package server

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// When the tools table cannot be read, Auto's nil base list must come back as
// an empty list: Norma reads nil as "install my own unconfined default tools".
func TestToolResolveCatalogFailureReturnsEmptyList(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close() // every query now fails without touching the network
	oldBinding, oldCapture := agent.FindingTrafficBindingEnabled(), agent.TrafficCaptureEnabled()
	t.Cleanup(func() {
		agent.SetToolResolve(nil)
		agent.SetFindingTrafficBindingEnabled(oldBinding)
		agent.SetTrafficCaptureEnabled(oldCapture)
	})
	wireTools(&db.DB{DB: sqlDB}, nil)

	got := agent.ToolResolve()(context.Background(), "auto", nil)
	if got == nil || len(got) != 0 {
		t.Fatalf("catalogue failure returned %#v, want an empty non-nil list", got)
	}

	// Unlike ordinary local-only code defaults, cve_lookup makes an outbound
	// request, so it must remain unavailable until its catalog binding is read.
	base := agent.NewToolSet(nil, "").WorkerTools()
	resolved := agent.ToolResolve()(context.Background(), "worker", base)
	for _, tool := range resolved {
		if tool.Name() == "cve_lookup" {
			t.Fatal("catalogue failure exposed cve_lookup without a verified binding")
		}
	}
	if _, ok := names(resolved)["knowledge_lookup"]; !ok {
		t.Fatal("catalogue failure unexpectedly removed the local knowledge_lookup tool")
	}

	sandboxRequired(t)
	required := agent.ToolResolve()(context.Background(), "worker", base)
	if _, ok := names(required)["cve_lookup"]; ok {
		t.Fatal("required-sandbox catalogue failure exposed cve_lookup without a task policy")
	}
}
