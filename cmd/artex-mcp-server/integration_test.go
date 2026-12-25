package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// End-to-end API + PostgreSQL test exercising artex-mcp-server against the real
// ARTEX HTTP handler and database. Skipped when ARTEX_PG_DSN is unset.
func TestMCPCreateTaskTurboDefaultAndScopeApprovalPG(t *testing.T) {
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

	const testPassword = "mcp-integration-test-password-1234"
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

	// Cancel server ctx so POST /api/tasks creates DB/manager state without launching background engines.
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
	domain := "mcp-" + sfx + ".example.test"
	companyID, added, _, invalid, validationErrs, err := pg.Companies().CreateCompanyWithScope(
		"MCPCo-"+sfx,
		"",
		[]db.ScopeInput{{Kind: "domain", Value: domain}},
		"operator company scope",
		true,
	)
	if err != nil || added != 1 || invalid != 0 || len(validationErrs) != 0 {
		t.Fatalf("CreateCompanyWithScope: id=%d added=%d invalid=%d errs=%v err=%v", companyID, added, invalid, validationErrs, err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(companyID) })

	// 1. artex_list_companies discovers the newly created company.
	listCompaniesOut := callMCPToolOK(t, mcpSrv, "artex_list_companies", map[string]any{})
	var companies []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(listCompaniesOut), &companies); err != nil {
		t.Fatalf("decode artex_list_companies response: %v (raw=%s)", err, listCompaniesOut)
	}
	foundCompany := false
	for _, c := range companies {
		if c.ID == companyID {
			foundCompany = true
			break
		}
	}
	if !foundCompany {
		t.Fatalf("company %d not found in artex_list_companies: %s", companyID, listCompaniesOut)
	}

	const goal = "Probe the lab target at http://127.0.0.1:9/v1 for unauthenticated data exposure; record one record as evidence and stop."

	// 2. Default artex_create_task with company_ids (turbo omitted) -> turbo=false, target_gate=true.
	defaultResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-default-" + sfx,
		"description": "MCP default turbo=false test",
		"goal":        goal,
		"company_ids": []int64{companyID},
	})
	if defaultResp.Turbo {
		t.Fatalf("default create response turbo = true, want false (raw=%s)", defaultResp.Raw)
	}
	if !defaultResp.TargetGate {
		t.Fatalf("default create response target_gate = false, want true (raw=%s)", defaultResp.Raw)
	}
	if !slices.Equal(defaultResp.CompanyIDs, []int64{companyID}) {
		t.Fatalf("default create response company_ids = %v, want [%d]", defaultResp.CompanyIDs, companyID)
	}

	storedDefault, err := pg.GetTask(defaultResp.TaskID)
	if err != nil || storedDefault == nil {
		t.Fatalf("GetTask(%d): task=%v err=%v", defaultResp.TaskID, storedDefault, err)
	}
	if storedDefault.Turbo || !storedDefault.TargetGate {
		t.Fatalf("stored default task turbo=%v target_gate=%v, want turbo=false target_gate=true", storedDefault.Turbo, storedDefault.TargetGate)
	}
	if count := countTurboChangedActivity(t, pg, storedDefault.ExplorationID); count != 0 {
		t.Fatalf("default task turbo_changed activity count = %d, want 0", count)
	}
	// POST /api/tasks records the operator-linked company scope (source='manual', approved_by_operator=true).
	verifyCompanyScopeRow(t, pg, defaultResp.TaskID, companyID)

	// Because turbo=false by default, agent-discovered scope rows within the company domain must NOT be auto-promoted.
	agentSubdomain := "api." + domain
	agentScopeDefault, err := pg.Assets().AddAgentScope(defaultResp.TaskID, "subdomain", agentSubdomain, "agent discovery", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope (default task): %v", err)
	}
	if agentScopeDefault.ApprovedByOperator || agentScopeDefault.Source != "agent" {
		t.Fatalf("default task AddAgentScope = %+v, want approved_by_operator=false source=agent", agentScopeDefault)
	}

	// 3. Explicit turbo:true opts in to Turbo mode and promotes in-scope agent rows.
	turboResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-turbo-" + sfx,
		"description": "MCP explicit turbo=true test",
		"goal":        goal,
		"company_ids": []int64{companyID},
		"turbo":       true,
	})
	if !turboResp.Turbo || !turboResp.TargetGate {
		t.Fatalf("explicit turbo create response turbo=%v target_gate=%v, want true/true (raw=%s)", turboResp.Turbo, turboResp.TargetGate, turboResp.Raw)
	}
	if !slices.Equal(turboResp.CompanyIDs, []int64{companyID}) {
		t.Fatalf("explicit turbo create response company_ids = %v, want [%d]", turboResp.CompanyIDs, companyID)
	}
	storedTurbo, err := pg.GetTask(turboResp.TaskID)
	if err != nil || storedTurbo == nil {
		t.Fatalf("GetTask(%d): task=%v err=%v", turboResp.TaskID, storedTurbo, err)
	}
	if !storedTurbo.Turbo || !storedTurbo.TargetGate {
		t.Fatalf("stored turbo task turbo=%v target_gate=%v, want true/true", storedTurbo.Turbo, storedTurbo.TargetGate)
	}
	if count := countTurboChangedActivity(t, pg, storedTurbo.ExplorationID); count != 1 {
		t.Fatalf("turbo task turbo_changed activity count = %d, want 1", count)
	}
	agentScopeTurbo, err := pg.Assets().AddAgentScope(turboResp.TaskID, "subdomain", agentSubdomain, "agent discovery", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope (turbo task): %v", err)
	}
	if !agentScopeTurbo.ApprovedByOperator || agentScopeTurbo.Source != db.DecidedByTurbo {
		t.Fatalf("turbo task AddAgentScope = %+v, want approved_by_operator=true source=%q", agentScopeTurbo, db.DecidedByTurbo)
	}

	// 4. Unlinked control task (no company_ids, default turbo=false) verifies company filtering excludes unlinked tasks.
	unlinkedResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-unlinked-" + sfx,
		"description": "MCP unlinked control task",
		"goal":        goal,
	})
	if unlinkedResp.Turbo || unlinkedResp.TargetGate || len(unlinkedResp.CompanyIDs) != 0 {
		t.Fatalf("unlinked create response turbo=%v target_gate=%v company_ids=%v, want false/false/empty (raw=%s)",
			unlinkedResp.Turbo, unlinkedResp.TargetGate, unlinkedResp.CompanyIDs, unlinkedResp.Raw)
	}

	// 5. artex_list_tasks filtered by company_id returns both linked tasks and excludes the unlinked control task.
	listTasksOut := callMCPToolOK(t, mcpSrv, "artex_list_tasks", map[string]any{
		"company_id": strconv.FormatInt(companyID, 10),
	})
	var listed struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(listTasksOut), &listed); err != nil {
		t.Fatalf("decode artex_list_tasks response: %v (raw=%s)", err, listTasksOut)
	}
	gotIDs := make([]string, 0, len(listed.Tasks))
	for _, item := range listed.Tasks {
		gotIDs = append(gotIDs, item.ID)
	}
	wantDefaultID := strconv.FormatInt(defaultResp.TaskID, 10)
	wantTurboID := strconv.FormatInt(turboResp.TaskID, 10)
	wantUnlinkedID := strconv.FormatInt(unlinkedResp.TaskID, 10)
	if !slices.Contains(gotIDs, wantDefaultID) || !slices.Contains(gotIDs, wantTurboID) {
		t.Fatalf("filtered artex_list_tasks ids = %v, want both %s and %s", gotIDs, wantDefaultID, wantTurboID)
	}
	if slices.Contains(gotIDs, wantUnlinkedID) {
		t.Fatalf("filtered artex_list_tasks ids = %v, unexpectedly included unlinked task %s", gotIDs, wantUnlinkedID)
	}

	// Unfiltered artex_list_tasks includes the unlinked control task as well.
	allTasksOut := callMCPToolOK(t, mcpSrv, "artex_list_tasks", map[string]any{})
	var allListed struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(allTasksOut), &allListed); err != nil {
		t.Fatalf("decode unfiltered artex_list_tasks response: %v (raw=%s)", err, allTasksOut)
	}
	allIDs := make([]string, 0, len(allListed.Tasks))
	for _, item := range allListed.Tasks {
		allIDs = append(allIDs, item.ID)
	}
	if !slices.Contains(allIDs, wantUnlinkedID) {
		t.Fatalf("unfiltered artex_list_tasks ids = %v, want unlinked control task %s", allIDs, wantUnlinkedID)
	}
}

type createdTaskResp struct {
	ID         string  `json:"id"`
	TaskID     int64   `json:"-"`
	CompanyIDs []int64 `json:"company_ids"`
	TargetGate bool    `json:"target_gate"`
	Turbo      bool    `json:"turbo"`
	Raw        string  `json:"-"`
}

func createTaskViaMCP(t *testing.T, srv *mcpServer, pg *db.DB, args map[string]any) createdTaskResp {
	t.Helper()
	raw := callMCPToolOK(t, srv, "artex_create_task", args)
	var out createdTaskResp
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode artex_create_task response: %v (raw=%s)", err, raw)
	}
	id, err := strconv.ParseInt(out.ID, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid created task id %q (raw=%s)", out.ID, raw)
	}
	out.TaskID = id
	out.Raw = raw
	t.Cleanup(func() { _ = pg.DeleteTask(id) })
	return out
}

func callMCPToolOK(t *testing.T, srv *mcpServer, name string, args map[string]any) string {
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
	if env.Result.IsError || len(env.Result.Content) == 0 {
		t.Fatalf("tool %s returned error or empty content: %s", name, out.String())
	}
	return env.Result.Content[0].Text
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
	resp, err := http.DefaultClient.Do(req)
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

func countTurboChangedActivity(t *testing.T, pg *db.DB, expID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, expID).Scan(&n); err != nil {
		t.Fatalf("count turbo_changed activity: %v", err)
	}
	return n
}

func verifyCompanyScopeRow(t *testing.T, pg *db.DB, taskID, companyID int64) {
	t.Helper()
	var source string
	var approved bool
	err := pg.QueryRow(
		`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`,
		taskID, companyID,
	).Scan(&source, &approved)
	if err != nil {
		t.Fatalf("query company task_scope row for task=%d company=%d: %v", taskID, companyID, err)
	}
	if source != "manual" || !approved {
		t.Fatalf("company task_scope row = (source=%q, approved_by_operator=%v), want (\"manual\", true)", source, approved)
	}
	// Sanity check: company egress snapshot row exists for the linked company domain.
	entries, err := pg.CompanyEgressForTask(taskID, companyID)
	if err != nil {
		t.Fatalf("CompanyEgressForTask(%d, %d): %v", taskID, companyID, err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected frozen company egress snapshot entries for task=%d company=%d, got none (%s)", taskID, companyID, fmt.Sprint(entries))
	}
}
