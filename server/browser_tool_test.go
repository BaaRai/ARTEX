package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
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

// TestBrowserProfileScope cobre o mapeamento RunInfo -> nome de diretório de perfil,
// que antes só era exercitado de longe pelo teste de isolamento do browser.
func TestBrowserProfileScope(t *testing.T) {
	if got := browserProfileScope(agent.RunInfo{TaskID: 7, IntentID: 1}); got != "task-7" {
		t.Errorf("task scope = %q, want task-7", got)
	}
	if got := browserProfileScope(agent.RunInfo{SessionID: "sess alpha/../x"}); !strings.HasPrefix(got, "session-") {
		t.Errorf("session scope = %q, want prefixo session-", got)
	} else if strings.ContainsAny(got[8:], "/\\.") {
		t.Errorf("session scope %q escapou do segmento sanitizado", got)
	}
	a := browserProfileScope(agent.RunInfo{})
	b := browserProfileScope(agent.RunInfo{})
	if a == b || !strings.HasPrefix(a, "run-") {
		t.Errorf("escopo efêmero deve ser único com prefixo run-: %q vs %q", a, b)
	}
}
