package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

// TestProxyRecordSearchGet is the Phase 1 smoke test: the recording proxy
// captures a live exchange, and traffic_search / traffic_get return it over
// stdio JSON-RPC.
func TestProxyRecordSearchGet(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"hello":"world"}`)
	}))
	defer target.Close()

	// Reserve a port, then hand it to the proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	dataDir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dataDir, "traffic"), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	var lastErr error
	for i := 0; i < 100; i++ {
		resp, err := client.Get(target.URL + "/api/user?id=1")
		if err == nil {
			resp.Body.Close()
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("proxy never became ready: %v", lastErr)
	}

	var count int
	for i := 0; i < 100; i++ {
		count, _ = tr.Count()
		if count > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if count == 0 {
		t.Fatal("exchange was not recorded")
	}

	st, err := store.Open(filepath.Join(dataDir, "plugin.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New("artex-mcp", "test", BuildTools(Deps{DataDir: dataDir, Traffic: tr, Store: st}))
	frames := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"traffic_search","arguments":{"host":"127.0.0.1","size":5}}}`,
	}
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(strings.Join(frames, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	responses := map[int]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad response line %q: %v", line, err)
		}
		responses[int(m["id"].(float64))] = m
	}

	tools := responses[2]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 16 {
		t.Fatalf("want 16 MCP tools, got %d", len(tools))
	}

	searchResult := responses[3]["result"].(map[string]any)
	if searchResult["isError"] == true {
		t.Fatalf("traffic_search failed: %v", searchResult)
	}
	text := searchResult["content"].([]any)[0].(map[string]any)["text"].(string)
	var parsed struct {
		Total int `json:"total"`
		Items []struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		t.Fatalf("search text is not json: %v\n%s", err, text)
	}
	if parsed.Total == 0 || len(parsed.Items) == 0 {
		t.Fatalf("search returned nothing: %s", text)
	}
	if !strings.Contains(parsed.Items[0].URL, "/api/user?id=1") {
		t.Errorf("unexpected url %q", parsed.Items[0].URL)
	}

	frame := fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"traffic_get","arguments":{"id":%q}}}`, parsed.Items[0].ID)
	out.Reset()
	if err := srv.ServeStdio(context.Background(), strings.NewReader(frame+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &m); err != nil {
		t.Fatal(err)
	}
	res := m["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("traffic_get failed: %v", res)
	}
	getText := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(getText, "hello") || !strings.Contains(getText, "/api/user") {
		t.Errorf("traffic_get content unexpected:\n%s", getText)
	}
}
