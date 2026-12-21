package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// The health columns must reflect the outcome of every connect attempt and
// transition cleanly down -> ok, so the UI badge and the mcp_status tool can
// show operators why a server's tools are missing (#38).
func TestMCPHealthStateTransitions(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	row := &db.MCPServer{Name: "health-test", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true}
	id, err := pg.SaveMCP(row)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })

	found := listMCPByName(t, pg, "health-test")
	if found.LastConnectAt != nil || found.LastConnectOK != nil || found.LastConnectErr != nil {
		t.Fatalf("fresh server should have no health state, got %+v", found)
	}

	if err := pg.UpdateMCPHealth(id, false, "connect: no route to host"); err != nil {
		t.Fatal(err)
	}
	found = listMCPByName(t, pg, "health-test")
	if found.LastConnectOK == nil || *found.LastConnectOK {
		t.Fatal("expected last_connect_ok = false after a failed connect")
	}
	if found.LastConnectErr == nil || !strings.Contains(*found.LastConnectErr, "no route") {
		t.Fatalf("expected the failure reason, got %+v", found.LastConnectErr)
	}

	if err := pg.UpdateMCPHealth(id, true, ""); err != nil {
		t.Fatal(err)
	}
	found = listMCPByName(t, pg, "health-test")
	if found.LastConnectOK == nil || !*found.LastConnectOK {
		t.Fatal("expected last_connect_ok = true after a successful connect")
	}
	if found.LastConnectErr != nil {
		t.Fatalf("expected the error cleared on success, got %q", *found.LastConnectErr)
	}
}

// The attempt timestamp must advance on every probe, even when the outcome is
// unchanged, and the latency must be recorded (F5).
func TestMCPHealthAttemptAlwaysAdvancesAndRecordsLatency(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	row := &db.MCPServer{Name: "health-timed", Transport: "http", URL: "http://127.0.0.1:1/mcp", Enabled: true}
	id, err := pg.SaveMCP(row)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.UpdateMCPHealthTimed(id, false, "connect: refused", 150*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	first := listMCPByName(t, pg, "health-timed")
	time.Sleep(5 * time.Millisecond) // keep the two now() values strictly ordered
	if err := pg.UpdateMCPHealthTimed(id, false, "connect: refused", 250*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	second := listMCPByName(t, pg, "health-timed")
	if first.LastConnectAt == nil || second.LastConnectAt == nil || !second.LastConnectAt.After(*first.LastConnectAt) {
		t.Fatalf("attempt timestamp did not advance: first=%v second=%v", first.LastConnectAt, second.LastConnectAt)
	}
	if second.LastConnectMs == nil || *second.LastConnectMs != 250 {
		t.Fatalf("latency not recorded: %+v", second.LastConnectMs)
	}
}

func TestMCPHealthStaleDecision(t *testing.T) {
	now := time.Now()
	if !mcpHealthStale(&db.MCPServer{}, now) {
		t.Fatal("a server never attempted must be stale")
	}
	recent := now.Add(-time.Minute)
	if mcpHealthStale(&db.MCPServer{LastConnectAt: &recent}, now) {
		t.Fatal("a recent attempt must not be stale")
	}
	old := now.Add(-mcpHealthTTL - time.Second)
	if !mcpHealthStale(&db.MCPServer{LastConnectAt: &old}, now) {
		t.Fatal("an old attempt must be stale")
	}
}

func listMCPByName(t *testing.T, pg *db.DB, name string) *db.MCPServer {
	t.Helper()
	rows, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("server %s not found", name)
	return nil
}

func stubCoreTool(name, desc string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func TestSyncMCPToolCacheUpdatesWhenChanged(t *testing.T) {
	var savedID int64
	var savedTools []db.MCPTool
	saveCalls := 0
	save := func(id int64, tools []db.MCPTool) error {
		saveCalls++
		savedID = id
		savedTools = tools
		return nil
	}

	live := []actool.CoreTool{
		stubCoreTool("mcp__rea__decompile", "decompile class"),
		stubCoreTool("mcp__rea__strings", "extract strings"),
	}

	// First connect populates an empty cache (0 -> 2).
	if !syncMCPToolCache(save, 9, nil, live) {
		t.Fatal("expected first sync to persist discovered tools")
	}
	if saveCalls != 1 || savedID != 9 || len(savedTools) != 2 {
		t.Fatalf("saveCalls=%d id=%d tools=%+v", saveCalls, savedID, savedTools)
	}

	// Subsequent connects with matching metadata skip redundant DB writes.
	cached := []db.MCPTool{
		{Name: "mcp__rea__strings", Description: "extract strings", Schema: json.RawMessage(`{}`)},
		{Name: "mcp__rea__decompile", Description: "decompile class", Schema: json.RawMessage(`{}`)},
	}
	if syncMCPToolCache(save, 9, cached, live) {
		t.Fatal("expected matching tool cache to skip write")
	}
	if saveCalls != 1 {
		t.Fatalf("saveCalls=%d, want 1", saveCalls)
	}

	// A cached names-only row is refreshed even when the names match, so older
	// installations gain the schema.
	namesOnly := []db.MCPTool{
		{Name: "mcp__rea__strings", Description: "extract strings"},
		{Name: "mcp__rea__decompile", Description: "decompile class"},
	}
	withSchema := []actool.CoreTool{
		actool.Build(actool.Spec{
			Name: "mcp__rea__decompile", Description: "decompile class",
			Schema: map[string]any{"type": "object"},
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		}),
		stubCoreTool("mcp__rea__strings", "extract strings"),
	}
	if !syncMCPToolCache(save, 9, namesOnly, withSchema) {
		t.Fatal("expected a schema difference to update the cache")
	}
	if saveCalls != 2 {
		t.Fatalf("saveCalls=%d, want 2", saveCalls)
	}

	// When tool set changes, cache updates again.
	live = append(live, stubCoreTool("mcp__rea__manifest", "inspect manifest"))
	if !syncMCPToolCache(save, 9, cached, live) {
		t.Fatal("expected changed tool set to update cache")
	}
	if saveCalls != 3 || len(savedTools) != 3 {
		t.Fatalf("saveCalls=%d tools=%+v", saveCalls, savedTools)
	}
}

func TestUnconfiguredStdioMCPHandlingAndStatus(t *testing.T) {
	noProfileErr := fmt.Errorf("%w: stdio MCP %q has no administrator runtime profile", sandbox.ErrBadRequest, "darknet-mcp")
	m := &db.MCPServer{ID: 12, Name: "darknet-mcp", Transport: "stdio", Enabled: true}

	var failLogs, skipLogs int
	var lastOK bool
	var lastErr string
	updateHealth := func(_ int64, ok bool, errMsg string) error {
		lastOK = ok
		lastErr = errMsg
		return nil
	}
	logFail := func(string, string, error) { failLogs++ }
	logSkip := func(string, ...any) { skipLogs++ }

	// First attempt logs one clean skip notice and marks unconfigured (no tools/list failure spam).
	handleMCPToolsListError(m, noProfileErr, updateHealth, logFail, logSkip)
	if failLogs != 0 || skipLogs != 1 {
		t.Fatalf("first unconfigured attempt: failLogs=%d skipLogs=%d, want 0 and 1", failLogs, skipLogs)
	}
	if lastOK || !strings.HasPrefix(lastErr, mcpUnconfiguredProfilePrefix) {
		t.Fatalf("unexpected health update: ok=%v err=%q", lastOK, lastErr)
	}

	// Repeated worker attempts after unconfigured is already recorded do not spam logs again.
	m.LastConnectErr = &lastErr
	handleMCPToolsListError(m, noProfileErr, updateHealth, logFail, logSkip)
	if failLogs != 0 || skipLogs != 1 {
		t.Fatalf("repeated unconfigured attempt spammed logs: failLogs=%d skipLogs=%d", failLogs, skipLogs)
	}

	// A genuine runtime failure still logs and records tools/list error.
	handleMCPToolsListError(m, errors.New("connection refused"), updateHealth, logFail, logSkip)
	if failLogs != 1 || !strings.HasPrefix(lastErr, "tools/list: ") {
		t.Fatalf("real failure handling: failLogs=%d lastErr=%q", failLogs, lastErr)
	}

	// Verify mcp_status formatting across ok, unconfigured, legacy unconfigured, and DOWN states.
	tTrue, tFalse := true, false
	unconfMsg := mcpUnconfiguredProfilePrefix + mcpUnconfiguredProfileMsg
	legacyNoProfile := `tools/list: bad request: stdio MCP "browser" has no administrator runtime profile`
	downMsg := "connect: no route to host"

	out := formatMCPStatus([]*db.MCPServer{
		{Name: "rea", Transport: "stdio", Enabled: true, Tools: []string{"mcp__rea__decompile", "mcp__rea__strings"}, LastConnectOK: &tTrue},
		{Name: "darknet-mcp", Transport: "stdio", Enabled: true, LastConnectOK: &tFalse, LastConnectErr: &unconfMsg},
		{Name: "browser", Transport: "stdio", Enabled: true, LastConnectOK: &tFalse, LastConnectErr: &legacyNoProfile},
		{Name: "remote-http", Transport: "http", Enabled: true, LastConnectOK: &tFalse, LastConnectErr: &downMsg},
	})
	for _, want := range []string{
		"- rea [stdio, enabled, 2 cached tools]: connected ok",
		"- darknet-mcp [stdio, enabled, 0 cached tools]: unconfigured/skipped (" + mcpUnconfiguredProfileMsg + ")",
		"- browser [stdio, enabled, 0 cached tools]: unconfigured/skipped (" + mcpUnconfiguredProfileMsg + ")",
		"- remote-http [http, enabled, 0 cached tools]: DOWN: connect: no route to host",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatMCPStatus missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "darknet-mcp [stdio, enabled, 0 cached tools]: DOWN:") || strings.Contains(out, "browser [stdio, enabled, 0 cached tools]: DOWN:") {
		t.Fatalf("unconfigured stdio MCPs must not be reported as DOWN:\n%s", out)
	}
}
