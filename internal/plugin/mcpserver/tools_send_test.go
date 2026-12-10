package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/sendguard"
	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

func sendTestDeps(t *testing.T, allowReplay bool) Deps {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	st, err := store.Open(filepath.Join(dir, "plugin.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p, err := st.CreateProject("P", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(p.ID, "allow_domain", "localhost", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(p.ID, "allow_domain", "127.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	return Deps{DataDir: dir, Traffic: tr, Store: st, AllowReplay: allowReplay}
}

// startLiveProxy opens a Traffic store with a running local recording proxy on
// an ephemeral loopback port in the given dataDir.
func startLiveProxy(t *testing.T, dataDir string) (*traffic.Traffic, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := traffic.Open(filepath.Join(dataDir, "traffic"), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { tr.Close() })
	go func() { _ = tr.Start() }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return tr, proxyAddr
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("recording proxy on %s did not become ready in time", proxyAddr)
	return nil, ""
}

func sendTestDepsWithProxy(t *testing.T) (Deps, string) {
	t.Helper()
	dir := t.TempDir()
	tr, proxyAddr := startLiveProxy(t, dir)
	st, err := store.Open(filepath.Join(dir, "plugin.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p, err := st.CreateProject("P", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(p.ID, "allow_domain", "localhost", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(p.ID, "allow_domain", "127.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	return Deps{DataDir: dir, Traffic: tr, Store: st, ProxyEnabled: true, AllowReplay: true}, proxyAddr
}

func findTool(tools []Tool, name string) (Tool, bool) {
	for _, tl := range tools {
		if tl.Name == name {
			return tl, true
		}
	}
	return Tool{}, false
}

func callSend(t *testing.T, tool Tool, args map[string]any) (string, error) {
	t.Helper()
	raw, _ := json.Marshal(args)
	return tool.Handler(context.Background(), raw)
}

func approveInTest(t *testing.T, dataDir, id string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	defer r.Close()
	rec, err := sendguard.ApproveInteractive(dataDir, id, r, &bytes.Buffer{}, false)
	if err != nil {
		t.Fatalf("ApproveInteractive: %v", err)
	}
	return rec.Token
}

func justifiedArgs() map[string]any {
	return map[string]any{
		"purpose":         "verify endpoint response behavior under controlled parameter input",
		"expected_result": "200 OK with expected JSON payload",
		"risk_notes":      "read-only verification on own test account, no data modification",
		"minimal":         true,
	}
}

func mergeArgs(parts ...map[string]any) map[string]any {
	out := map[string]any{}
	for _, m := range parts {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func TestRequestSendHiddenByDefault(t *testing.T) {
	if _, ok := findTool(BuildTools(sendTestDeps(t, false)), "request_send"); ok {
		t.Fatal("request_send must not be registered without --enable-replay")
	}
}

func TestRequestSendThreeGates(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer target.Close()

	deps, _ := sendTestDepsWithProxy(t)
	tool, ok := findTool(BuildTools(deps), "request_send")
	if !ok {
		t.Fatal("request_send missing with AllowReplay")
	}
	if !tool.Destructive || !tool.OpenWorld || tool.ReadOnly {
		t.Fatalf("request_send must be marked Destructive=true OpenWorld=true ReadOnly=false")
	}
	base := map[string]any{"method": "GET", "url": target.URL + "/rest/products"}

	// Gate 2: missing justification
	if _, err := callSend(t, tool, map[string]any{"action": "preview"}); err == nil || !strings.Contains(err.Error(), "gate 2") {
		t.Fatalf("missing purpose must fail gate 2, got %v", err)
	}

	// Gate 1: out of scope
	if _, err := callSend(t, tool, mergeArgs(map[string]any{"action": "preview", "method": "GET", "url": "https://out-of-scope.example/"}, justifiedArgs())); err == nil || !strings.Contains(err.Error(), "gate 1") {
		t.Fatalf("out-of-scope must fail gate 1, got %v", err)
	}

	// Gate 1: disallowed method
	if _, err := callSend(t, tool, mergeArgs(map[string]any{"action": "preview", "method": "DELETE", "url": target.URL + "/api/items/1"}, justifiedArgs())); err == nil || !strings.Contains(err.Error(), "gate 1") {
		t.Fatalf("DELETE must fail gate 1, got %v", err)
	}

	// Preview passes, writes pending file on disk, and reports recorded_will_be=true.
	text, err := callSend(t, tool, mergeArgs(map[string]any{"action": "preview"}, base, justifiedArgs()))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	var pv struct {
		ApprovalID     string `json:"approval_id"`
		ApproveCommand string `json:"approve_command"`
		RecordedWillBe bool   `json:"recorded_will_be"`
		Risk           struct {
			Allowed bool   `json:"allowed"`
			Risk    string `json:"risk"`
		} `json:"risk"`
	}
	if err := json.Unmarshal([]byte(text), &pv); err != nil {
		t.Fatal(err)
	}
	if pv.ApprovalID == "" || !pv.Risk.Allowed || pv.Risk.Risk != "low" || !pv.RecordedWillBe || !strings.Contains(pv.ApproveCommand, "artex-mcp approve") {
		t.Fatalf("unexpected preview: %s", text)
	}

	// Gate 3: send without approval_token fails
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID}); err == nil || !strings.Contains(err.Error(), "gate 3") {
		t.Fatalf("send without approval_token must fail gate 3, got %v", err)
	}

	// Gate 3: forged token before human CLI approval must fail
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": "forged"}); err == nil || !strings.Contains(err.Error(), "NOT been approved") {
		t.Fatalf("forged token before human approval must fail, got %v", err)
	}

	// Human approves out-of-band in CLI
	tok := approveInTest(t, deps.DataDir, pv.ApprovalID)

	// Valid send succeeds through the recording proxy and returns exchange_id
	sendText, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok})
	if err != nil {
		t.Fatalf("approved send failed: %v", err)
	}
	var sendRes struct {
		Status     int    `json:"status"`
		Recorded   bool   `json:"recorded"`
		ExchangeID string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(sendText), &sendRes); err != nil {
		t.Fatal(err)
	}
	if sendRes.Status != 200 || !sendRes.Recorded || sendRes.ExchangeID == "" {
		t.Fatalf("unexpected send result: %s", sendText)
	}

	// Single-use: repeating the exact same approval_id + token fails
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err == nil || !strings.Contains(err.Error(), "unknown or already used") {
		t.Fatalf("approval id must be single-use, got %v", err)
	}
}

func TestRequestSendNoBurnOnProxyUnavailableOrRateLimit(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	// Step 1: Preview and approve while proxy is NOT running.
	depsNoProxy := sendTestDeps(t, true)
	toolNoProxy, _ := findTool(BuildTools(depsNoProxy), "request_send")
	prevText, err := callSend(t, toolNoProxy, mergeArgs(map[string]any{
		"action": "preview",
		"method": "GET",
		"url":    target.URL + "/health",
	}, justifiedArgs()))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	var pv struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal([]byte(prevText), &pv)
	tok := approveInTest(t, depsNoProxy.DataDir, pv.ApprovalID)

	// Send fails because proxy is not running — MUST NOT burn the approval token.
	if _, err := callSend(t, toolNoProxy, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err == nil || !strings.Contains(err.Error(), "recording proxy is not running") {
		t.Fatalf("expected proxy not running error, got %v", err)
	}
	// Pending approval must still exist on disk.
	if _, err := sendguard.ReadPending(depsNoProxy.DataDir, pv.ApprovalID); err != nil {
		t.Fatalf("pending approval was burned when proxy was down: %v", err)
	}

	// Step 2: Start a live proxy pointing to the same DataDir and construct a NEW tool instance
	// (also verifying disk source of truth across sendState instances).
	liveTr, _ := startLiveProxy(t, depsNoProxy.DataDir)
	depsWithProxy := Deps{
		DataDir:      depsNoProxy.DataDir,
		Traffic:      liveTr,
		Store:        depsNoProxy.Store,
		ProxyEnabled: true,
		AllowReplay:  true,
	}
	toolWithProxy, _ := findTool(BuildTools(depsWithProxy), "request_send")

	// The exact same approval_id + token succeeds now that proxy is running.
	if _, err := callSend(t, toolWithProxy, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err != nil {
		t.Fatalf("expected unburned approval to succeed once proxy is running, got %v", err)
	}

	// Step 3: Immediately preview and approve a second request within the 5s rate-limit window.
	prevText2, err := callSend(t, toolWithProxy, mergeArgs(map[string]any{
		"action": "preview",
		"method": "GET",
		"url":    target.URL + "/health?second=1",
	}, justifiedArgs()))
	if err != nil {
		t.Fatalf("preview 2: %v", err)
	}
	var pv2 struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal([]byte(prevText2), &pv2)
	tok2 := approveInTest(t, depsWithProxy.DataDir, pv2.ApprovalID)

	// Sending immediately triggers rate limit — MUST NOT burn tok2.
	if _, err := callSend(t, toolWithProxy, map[string]any{"action": "send", "approval_id": pv2.ApprovalID, "approval_token": tok2}); err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("expected rate limit error, got %v", err)
	}
	// Pending and approved files for pv2 must still be intact and consumable by a fresh sendState.
	if _, err := sendguard.ReadPending(depsWithProxy.DataDir, pv2.ApprovalID); err != nil {
		t.Fatalf("approval was burned on rate limit: %v", err)
	}
	freshTool, _ := findTool(BuildTools(depsWithProxy), "request_send")
	if _, err := callSend(t, freshTool, map[string]any{"action": "send", "approval_id": pv2.ApprovalID, "approval_token": tok2}); err != nil {
		t.Fatalf("expected unburned rate-limited approval to succeed on fresh instance, got %v", err)
	}
}

func TestRequestSendDiskSourceOfTruthAndTamperDetection(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	deps, _ := sendTestDepsWithProxy(t)
	toolA, _ := findTool(BuildTools(deps), "request_send")
	toolB, _ := findTool(BuildTools(deps), "request_send") // distinct sendState instance

	// Preview on toolA, approve on disk, tamper pending file URL -> send on toolB must refuse.
	prevText, err := callSend(t, toolA, mergeArgs(map[string]any{
		"action": "preview",
		"method": "GET",
		"url":    target.URL + "/safe",
	}, justifiedArgs()))
	if err != nil {
		t.Fatal(err)
	}
	var pv struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal([]byte(prevText), &pv)
	tok := approveInTest(t, deps.DataDir, pv.ApprovalID)

	// Tamper the pending file on disk after human approval.
	pendFile := filepath.Join(deps.DataDir, "approvals", pv.ApprovalID+".pending.json")
	raw, err := os.ReadFile(pendFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "/safe", "/tampered", 1)
	if err := os.WriteFile(pendFile, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := callSend(t, toolB, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("tampered pending payload must fail RequestHash verification, got %v", err)
	}
}

func TestRequestSendScopeRevokedOnSendRefused(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	deps, _ := sendTestDepsWithProxy(t)
	tool, _ := findTool(BuildTools(deps), "request_send")

	prevText, err := callSend(t, tool, mergeArgs(map[string]any{
		"action": "preview",
		"method": "GET",
		"url":    target.URL + "/item",
	}, justifiedArgs()))
	if err != nil {
		t.Fatal(err)
	}
	var pv struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal([]byte(prevText), &pv)
	tok := approveInTest(t, deps.DataDir, pv.ApprovalID)

	// Add an explicit deny rule for 127.0.0.1 after preview/approval.
	p, err := deps.Store.ActiveProject()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Store.AddScopeRule(p.ID, "deny_domain", "127.0.0.1", "revoked"); err != nil {
		t.Fatal(err)
	}

	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err == nil || !strings.Contains(err.Error(), "gate 1") {
		t.Fatalf("revoked scope must refuse at gate 1 on send, got %v", err)
	}
}

func TestRequestSendFromExchangeDeriveAndStructuredDiff(t *testing.T) {
	var seenHeaders http.Header
	var seenBody string
	var seenPath string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		seenHeaders = r.Header.Clone()
		seenBody = string(bodyBytes)
		seenPath = r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("mode") == "v2" {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":1,"name":"alice","email":"alice@example.test","profile":{"tier":"pro"}}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":1,"name":"alice","legacy_flag":true}`)
	}))
	defer target.Close()

	deps, proxyAddr := sendTestDepsWithProxy(t)

	// Record a baseline exchange through the proxy.
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	baseReq, err := http.NewRequest("POST", target.URL+"/api/items?mode=v1", strings.NewReader(`{"v":1}`))
	if err != nil {
		t.Fatal(err)
	}
	baseReq.Header.Set("Content-Type", "application/json")
	baseReq.Header.Set("Authorization", "Bearer baseline-token")
	baseReq.Header.Set("X-Keep", "stay")
	baseReq.Header.Set("X-Drop", "remove-me")
	baseReq.Header.Set("Accept-Encoding", "gzip")
	baseReq.Header.Set("Proxy-Connection", "keep-alive")
	baseResp, err := client.Do(baseReq)
	if err != nil {
		t.Fatalf("baseline request: %v", err)
	}
	_, _ = io.ReadAll(baseResp.Body)
	baseResp.Body.Close()

	var baseID string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, _, _ := deps.Traffic.Page(traffic.PageQuery{Host: "127.0.0.1", RespMin: -1, RespMax: -1}, 0, 10)
		if len(rows) > 0 {
			baseID = rows[0].ID
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if baseID == "" {
		t.Fatal("baseline exchange was not recorded")
	}

	tool, _ := findTool(BuildTools(deps), "request_send")

	// Preview derived from baseline exchange with incremental overrides.
	prevText, err := callSend(t, tool, mergeArgs(map[string]any{
		"action":           "preview",
		"from_exchange_id": baseID,
		"url":              target.URL + "/api/items?mode=v2",
		"headers": []map[string]string{
			{"name": "Authorization", "value": "Bearer updated-token"},
			{"name": "X-Drop", "value": ""},
			{"name": "X-Added", "value": "added-val"},
		},
		"body": `{"v":2}`,
	}, justifiedArgs()))
	if err != nil {
		t.Fatalf("derived preview: %v", err)
	}

	var pv struct {
		ApprovalID          string   `json:"approval_id"`
		DerivedFrom         string   `json:"derived_from"`
		ModifiedFields      []string `json:"modified_fields"`
		CompareToExchangeID string   `json:"compare_to_exchange_id"`
		RecordedWillBe      bool     `json:"recorded_will_be"`
		Preview             struct {
			Method  string             `json:"method"`
			URL     string             `json:"url"`
			Headers []sendguard.Header `json:"headers"`
			Body    string             `json:"body"`
		} `json:"preview"`
	}
	if err := json.Unmarshal([]byte(prevText), &pv); err != nil {
		t.Fatal(err)
	}
	if pv.DerivedFrom != baseID || pv.CompareToExchangeID != baseID || !pv.RecordedWillBe {
		t.Fatalf("unexpected derived metadata: %s", prevText)
	}
	if pv.Preview.Method != "POST" || pv.Preview.URL != target.URL+"/api/items?mode=v2" || pv.Preview.Body != `{"v":2}` {
		t.Fatalf("unexpected derived preview request: %+v", pv.Preview)
	}

	hdrMap := map[string]string{}
	for _, h := range pv.Preview.Headers {
		lower := strings.ToLower(h.Name)
		if lower == "host" || lower == "content-length" || lower == "accept-encoding" || lower == "connection" || lower == "proxy-connection" {
			t.Fatalf("hop-by-hop header %q must be stripped during derivation", h.Name)
		}
		hdrMap[lower] = h.Value
	}
	if hdrMap["authorization"] != "Bearer updated-token" || hdrMap["x-keep"] != "stay" || hdrMap["x-added"] != "added-val" {
		t.Fatalf("unexpected derived headers: %+v", hdrMap)
	}
	if _, stillHasDrop := hdrMap["x-drop"]; stillHasDrop {
		t.Fatalf("empty value override must delete X-Drop, got %+v", hdrMap)
	}

	wantMods := []string{"url", "headers:Authorization", "headers:X-Drop", "headers:X-Added", "body"}
	if !reflect.DeepEqual(pv.ModifiedFields, wantMods) {
		t.Fatalf("modified_fields = %v, want %v", pv.ModifiedFields, wantMods)
	}

	// Approve and send; verify auto exchange_id and structured baseline diff.
	tok := approveInTest(t, deps.DataDir, pv.ApprovalID)
	sendText, err := callSend(t, tool, map[string]any{
		"action":         "send",
		"approval_id":    pv.ApprovalID,
		"approval_token": tok,
	})
	if err != nil {
		t.Fatalf("derived send: %v", err)
	}

	if seenPath != "/api/items?mode=v2" || seenBody != `{"v":2}` || seenHeaders.Get("Authorization") != "Bearer updated-token" || seenHeaders.Get("X-Keep") != "stay" || seenHeaders.Get("X-Drop") != "" || seenHeaders.Get("X-Added") != "added-val" {
		t.Fatalf("target received unexpected request: path=%q body=%q headers=%+v", seenPath, seenBody, seenHeaders)
	}

	var sendRes struct {
		Status     int          `json:"status"`
		Recorded   bool         `json:"recorded"`
		ExchangeID string       `json:"exchange_id"`
		Diff       responseDiff `json:"diff"`
	}
	if err := json.Unmarshal([]byte(sendText), &sendRes); err != nil {
		t.Fatal(err)
	}
	if sendRes.Status != http.StatusCreated || !sendRes.Recorded || sendRes.ExchangeID == "" || sendRes.ExchangeID == baseID {
		t.Fatalf("unexpected send result: %s", sendText)
	}
	if sendRes.Diff.BaselineExchangeID != baseID ||
		sendRes.Diff.StatusBefore != http.StatusOK ||
		sendRes.Diff.StatusAfter != http.StatusCreated ||
		!sendRes.Diff.StatusChanged ||
		sendRes.Diff.BodyHashEqual ||
		sendRes.Diff.LengthDelta != sendRes.Diff.LengthAfter-sendRes.Diff.LengthBefore {
		t.Fatalf("unexpected diff summary: %+v", sendRes.Diff)
	}
	wantAdded := []string{"email", "profile", "profile.tier"}
	wantRemoved := []string{"legacy_flag"}
	if !reflect.DeepEqual(sendRes.Diff.JSONAddedKeys, wantAdded) {
		t.Fatalf("json_added_keys = %v, want %v", sendRes.Diff.JSONAddedKeys, wantAdded)
	}
	if !reflect.DeepEqual(sendRes.Diff.JSONRemovedKeys, wantRemoved) {
		t.Fatalf("json_removed_keys = %v, want %v", sendRes.Diff.JSONRemovedKeys, wantRemoved)
	}
}

func TestDiffJSONKeysEdgeCases(t *testing.T) {
	// Identical JSON -> empty non-nil slices.
	added, removed := diffJSONKeys(`{"a":1,"b":{"c":2}}`, `{"a":1,"b":{"c":2}}`)
	if len(added) != 0 || len(removed) != 0 || added == nil || removed == nil {
		t.Fatalf("expected empty non-nil slices, got added=%v removed=%v", added, removed)
	}

	// Non-JSON bodies -> empty non-nil slices.
	added, removed = diffJSONKeys(`<html>before</html>`, `<html>after</html>`)
	if len(added) != 0 || len(removed) != 0 || added == nil || removed == nil {
		t.Fatalf("expected empty non-nil slices for HTML, got added=%v removed=%v", added, removed)
	}
}
