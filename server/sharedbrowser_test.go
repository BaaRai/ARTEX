package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sharedbrowser"
)

func TestSharedBrowserMCPArgs(t *testing.T) {
	in := []string{"--headless", "--browser", "chromium", "--proxy-server", "http://127.0.0.1:8788",
		"--isolated", "--user-data-dir=/tmp/x", "--caps", "vision", "--cdp-endpoint", "http://old", "--storage-state", "s.json"}
	got := sharedBrowserMCPArgs(in, "ws://127.0.0.1:9222/cdp/tok/devtools/browser")
	want := []string{"--browser", "chromium", "--caps", "vision", "--cdp-endpoint", "ws://127.0.0.1:9222/cdp/tok/devtools/browser"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if len(in) != 13 {
		t.Fatalf("input slice was modified")
	}
}

func TestBrowserMCPProxy(t *testing.T) {
	p, ca := browserMCPProxy([]string{"--headless", "--proxy-server", "http://127.0.0.1:8788"}, map[string]string{"NODE_EXTRA_CA_CERTS": "/app/data/ca.pem"})
	if p != "http://127.0.0.1:8788" || ca != "/app/data/ca.pem" {
		t.Fatalf("capture proxy: got %q %q", p, ca)
	}
	p, ca = browserMCPProxy([]string{"--proxy-server=socks5://10.0.0.1:1080"}, map[string]string{})
	if p != "socks5://10.0.0.1:1080" || ca != "" {
		t.Fatalf("global proxy: got %q %q", p, ca)
	}
	if p, ca = browserMCPProxy([]string{"--headless"}, nil); p != "" || ca != "" {
		t.Fatalf("no proxy: got %q %q", p, ca)
	}
}

func TestIsSharedBrowserMCP(t *testing.T) {
	row := func(name, transport, cmd string, args ...string) *db.MCPServer {
		raw, _ := json.Marshal(args)
		return &db.MCPServer{Name: name, Transport: transport, Command: cmd, Args: raw}
	}
	if !isSharedBrowserMCP(row("browser", "stdio", "playwright-mcp", "--headless")) {
		t.Error("seeded row not recognized")
	}
	if !isSharedBrowserMCP(row("browser", "stdio", "npx", "-y", "@playwright/mcp@latest")) {
		t.Error("npx row not recognized")
	}
	if isSharedBrowserMCP(row("browser", "stdio", "my-own-browser-mcp")) {
		t.Error("a custom browser MCP must be left alone")
	}
	if isSharedBrowserMCP(row("other", "stdio", "playwright-mcp")) {
		t.Error("only the seeded name is taken over")
	}
	if isSharedBrowserMCP(row("browser", "http", "playwright-mcp")) {
		t.Error("only stdio rows are taken over")
	}
}

func TestBrowserRunHolder(t *testing.T) {
	k, _ := browserRunHolder(agent.RunInfo{TaskID: 7, IntentID: 42}, "worker")
	k2, _ := browserRunHolder(agent.RunInfo{TaskID: 7, IntentID: 42}, "pentest")
	if k != "t7/i42" || k != k2 {
		t.Fatalf("intent holder must not depend on the agent key (ask_operator uses it): %q %q", k, k2)
	}
	a, _ := browserRunHolder(agent.RunInfo{}, "chat")
	b, _ := browserRunHolder(agent.RunInfo{}, "chat")
	if a == b {
		t.Fatal("runs without an identity must get distinct holders")
	}
}

// TestSharedBrowserOptInDefaultOff verifies that the shared browser is off by
// default unless explicitly enabled.
func TestSharedBrowserOptInDefaultOff(t *testing.T) {
	s := &Server{}
	if s.sharedBrowserOn || s.browser != nil {
		t.Fatalf("shared browser must default to off")
	}
	w := httptest.NewRecorder()
	s.browserStatus(w, httptest.NewRequest(http.MethodGet, "/api/browser/status", nil))
	if w.Code != 200 {
		t.Fatalf("status HTTP %d", w.Code)
	}
	var st sharedbrowser.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.Enabled || st.Running {
		t.Fatalf("unexpected default status: %+v err=%v", st, err)
	}
	w2 := httptest.NewRecorder()
	s.browserStart(w2, httptest.NewRequest(http.MethodPost, "/api/browser/start", nil))
	if w2.Code != 409 || !strings.Contains(w2.Body.String(), "opt-in") {
		t.Fatalf("disabled start: code=%d body=%s", w2.Code, w2.Body.String())
	}
}

// TestBrowserProfileScopeIsolation verifies distinct tasks and sessions get
// distinct profile scopes and an untrusted session ID cannot carry a path. The
// directory side is TestSharedBrowserProfileIsolation in package sharedbrowser.
func TestBrowserProfileScopeIsolation(t *testing.T) {
	sTask1 := browserProfileScope(agent.RunInfo{TaskID: 1, IntentID: 10})
	sTask2 := browserProfileScope(agent.RunInfo{TaskID: 2, IntentID: 10})
	sSessA := browserProfileScope(agent.RunInfo{SessionID: "sess-alpha"})
	sSessB := browserProfileScope(agent.RunInfo{SessionID: "sess-beta"})
	sEvil := browserProfileScope(agent.RunInfo{SessionID: "../../etc/passwd"})

	if sTask1 == sTask2 || sSessA == sSessB || sTask1 == sSessA {
		t.Fatalf("scopes must be distinct: %q %q %q %q", sTask1, sTask2, sSessA, sSessB)
	}
	if strings.ContainsAny(sEvil, `/\`) || strings.Contains(sEvil, "..") {
		t.Fatalf("session scope kept path syntax: %q", sEvil)
	}
}

// TestTaskBrowserUAOptIn: the shared browser carries a task's label only when
// its task_user_agents entry opts the browser in; other entries keep their
// origin-limited label off the browser.
func TestTaskBrowserUAOptIn(t *testing.T) {
	var agents config.TaskUserAgents
	if err := json.Unmarshal([]byte(`{
		"7":{"origins":["https://a.test"],"reference":"R7"},
		"9":{"origins":["https://a.test"],"reference":"R9","browser":true}
	}`), &agents); err != nil {
		t.Fatal(err)
	}
	lookup := taskBrowserUA(agents)
	if got := lookup("9"); got != "ARTEX-Assessment/1.0 (engagement=R9)" {
		t.Errorf("opted-in task = %q", got)
	}
	for _, id := range []string{"7", "8", ""} {
		if got := lookup(id); got != "" {
			t.Errorf("task %q = %q, want no browser label", id, got)
		}
	}
	if got := taskBrowserUA(nil)("9"); got != "" {
		t.Errorf("no entries = %q, want empty", got)
	}
}
