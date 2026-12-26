package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("mcpserver")
	// Fixed test key via env so server.NewManager's InitSecrets never writes a
	// keys/secret.key file into the package working directory.
	if os.Getenv("ARTEX_SECRET_KEY") == "" {
		_ = os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	}
	os.Exit(m.Run())
}

// TestValidFindingStatusesMatchDB guards against drift (additions or removals)
// between the standalone MCP binary's validFindingStatuses slice and
// db.FindingStatuses() (the single source of truth used by db.ValidFindingStatus)
// without importing db into production main.go.
func TestValidFindingStatusesMatchDB(t *testing.T) {
	t.Parallel()
	want := db.FindingStatuses()
	if !slices.Equal(validFindingStatuses, want) {
		t.Fatalf("validFindingStatuses = %v, want %v", validFindingStatuses, want)
	}
	for _, s := range validFindingStatuses {
		if !db.ValidFindingStatus(s) {
			t.Errorf("db.ValidFindingStatus(%q) = false, want true", s)
		}
	}
	// Verify FindingStatuses returns a defensive copy that cannot mutate db validation.
	want[0] = "mutated_status"
	if !db.ValidFindingStatus(db.FindingPending) || db.ValidFindingStatus("mutated_status") {
		t.Fatal("mutating db.FindingStatuses() affected db.ValidFindingStatus")
	}
}

// End-to-end API + PostgreSQL test exercising artex_set_finding_status against
// the real ARTEX HTTP handler and database. Skipped when ARTEX_PG_DSN is unset.
func TestMCPSetFindingStatusPG(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	t.Setenv("ARTEX_SANDBOX", "")

	mgr, err := server.NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager with ARTEX_PG_DSN set: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	pg := mgr.PG()
	if pg == nil {
		t.Fatal("PG store is nil with ARTEX_PG_DSN set")
	}

	const testPassword = "mcp-finding-status-test-password-1234"
	u, err := pg.GetUserByUsername("ARTEX")
	if err != nil || u == nil {
		t.Fatalf("lookup ARTEX user: user=%v err=%v", u, err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if ok, err := pg.SetUserPassword(u.ID, string(hash)); err != nil || !ok {
		t.Fatalf("set ARTEX password: ok=%v err=%v", ok, err)
	}

	// Cancel server ctx so we exercise HTTP routes + DB without launching background engines.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	apiSrv := server.New(ctx, mgr, t.TempDir(), t.TempDir(), t.TempDir())
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	token := loginForTestToken(t, ts.URL, "ARTEX", testPassword)
	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatalf("newAPIClient: %v", err)
	}
	mcpSrv := newMCPServer(client)

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	tk, err := pg.CreateTaskWithOptions("mcp-status-"+sfx, "verify finding status via MCP", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(tk.ID) })

	es := pg.Exploration(tk.ExplorationID)
	goalID, err := es.AddNode(db.KindGoal, map[string]any{"text": "prove finding " + sfx}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatalf("AddNode goal: %v", err)
	}

	bgCtx := context.Background()
	targetRec, err := es.RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk.ID,
		ExplorationID: tk.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "target finding " + sfx,
		Severity:      "low",
		Summary:       "target summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding target: %v", err)
	}
	controlRec, err := es.RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk.ID,
		ExplorationID: tk.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "control finding " + sfx,
		Severity:      "low",
		Summary:       "control summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding control: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2)`, targetRec.FindingID, controlRec.FindingID)
		_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id IN ($1,$2))`, targetRec.FindingID, controlRec.FindingID)
		_, _ = pg.DeleteFinding(targetRec.FindingID)
		_, _ = pg.DeleteFinding(controlRec.FindingID)
	})

	if err := es.Link(targetRec.NodeID, db.RelProves, goalID); err != nil {
		t.Fatalf("Link proves: %v", err)
	}
	if err := es.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("SetNodeState met: %v", err)
	}

	targetIDStr := strconv.FormatInt(targetRec.FindingID, 10)

	// 1. Set target finding to risk_accepted: persists to DB + node mirror, keeps goal met, leaves control untouched.
	respText := callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingRiskAccepted,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingRiskAccepted)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingRiskAccepted, db.FindingRiskAccepted)
	assertGoalNodeState(t, es, goalID, "met")
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")

	// 2. Set target finding to false_positive: persists to DB + node mirror and reopens the proved goal.
	respText = callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingFalsePositive,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingFalsePositive)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFalsePositive, db.FindingFalsePositive)
	assertGoalNodeState(t, es, goalID, "open")
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")

	// 3. Set target finding to fixed: persists cleanly and leaves control untouched.
	respText = callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingFixed,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFixed, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")

	// 4. Missing finding ID returns isError:true with HTTP 404 and leaves target/control untouched.
	errText := callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": "999999999",
		"status":     db.FindingFixed,
	})
	if !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("missing finding error = %q, want HTTP 404", errText)
	}

	// 5. Invalid status and unsupported extra fields are rejected client-side and do not mutate DB.
	errText = callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     "not_a_status",
	})
	if !strings.Contains(errText, "invalid status") {
		t.Fatalf("invalid status error = %q, want invalid status", errText)
	}
	errText = callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingConfirmed,
		"note":       "unsupported field",
	})
	if !strings.Contains(errText, "unknown field") {
		t.Fatalf("extra field error = %q, want unknown field", errText)
	}
	// 6. Unauthenticated MCP client receives HTTP 401 and cannot mutate finding status.
	unauthClient, err := newAPIClient(ts.URL, "")
	if err != nil {
		t.Fatalf("newAPIClient unauth: %v", err)
	}
	unauthSrv := newMCPServer(unauthClient)
	errText = callMCPToolErr(t, unauthSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingIgnored,
	})
	if !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated error = %q, want HTTP 401", errText)
	}
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFixed, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")
}

func assertFindingDTOStatus(t *testing.T, raw string, wantID int64, wantStatus string) {
	t.Helper()
	var dto struct {
		ID        string `json:"id"`
		FindingID string `json:"finding_id"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &dto); err != nil {
		t.Fatalf("decode finding response: %v (raw=%s)", err, raw)
	}
	wantIDStr := strconv.FormatInt(wantID, 10)
	if dto.FindingID != wantIDStr || dto.ID != wantIDStr {
		t.Fatalf("response id=%q finding_id=%q, want both %q (raw=%s)", dto.ID, dto.FindingID, wantIDStr, raw)
	}
	if dto.Status != wantStatus {
		t.Fatalf("response status = %q, want %q (raw=%s)", dto.Status, wantStatus, raw)
	}
}

func assertStoredFindingAndNodeStatus(t *testing.T, pg *db.DB, findingID, nodeID int64, wantStatus, wantNodeStatus string) {
	t.Helper()
	f, err := pg.GetFinding(findingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): f=%v err=%v", findingID, f, err)
	}
	if f.Status != wantStatus {
		t.Fatalf("findings[%d].status = %q, want %q", findingID, f.Status, wantStatus)
	}
	var payload []byte
	if err := pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&payload); err != nil {
		t.Fatalf("query exploration_nodes[%d]: %v", nodeID, err)
	}
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatalf("unmarshal node payload: %v", err)
	}
	if got, _ := p["status"].(string); got != wantNodeStatus {
		t.Fatalf("exploration_nodes[%d].payload.status = %q, want %q (payload=%s)", nodeID, got, wantNodeStatus, payload)
	}
}

func assertGoalNodeState(t *testing.T, es *db.ExplorationStore, goalID int64, wantState string) {
	t.Helper()
	n, err := es.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("GetNode(%d): node=%v err=%v", goalID, n, err)
	}
	if n.State != wantState {
		t.Fatalf("goal %d state = %q, want %q", goalID, n.State, wantState)
	}
}

func callMCPTool(t *testing.T, srv *mcpServer, name string, args map[string]any) (text string, isErr bool) {
	t.Helper()
	reqLine, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatalf("marshal RPC request: %v", err)
	}
	var out bytes.Buffer
	if err := srv.serve(context.Background(), bytes.NewReader(append(reqLine, '\n')), &out); err != nil {
		t.Fatalf("serve %s: %v", name, err)
	}
	var env struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode RPC response for %s: %v (raw=%s)", name, err, out.String())
	}
	if env.Error != nil {
		t.Fatalf("RPC error for %s: %+v", name, env.Error)
	}
	if len(env.Result.Content) == 0 {
		t.Fatalf("tool %s returned empty content: %s", name, out.String())
	}
	return env.Result.Content[0].Text, env.Result.IsError
}

func callMCPToolOK(t *testing.T, srv *mcpServer, name string, args map[string]any) string {
	t.Helper()
	text, isErr := callMCPTool(t, srv, name, args)
	if isErr {
		t.Fatalf("tool %s returned unexpected error: %s", name, text)
	}
	return text
}

func callMCPToolErr(t *testing.T, srv *mcpServer, name string, args map[string]any) string {
	t.Helper()
	text, isErr := callMCPTool(t, srv, name, args)
	if !isErr {
		t.Fatalf("tool %s succeeded unexpectedly: %s", name, text)
	}
	return text
}

func loginForTestToken(t *testing.T, baseURL, username, password string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		t.Fatalf("marshal login body: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new login request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/auth/login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/login status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || strings.TrimSpace(out.Token) == "" {
		t.Fatalf("decode login token: token=%q err=%v", out.Token, err)
	}
	return out.Token
}
