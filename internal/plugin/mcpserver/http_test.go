package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postJSON(t *testing.T, url, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHTTPTransport(t *testing.T) {
	s := New("test", "1.0", []Tool{echoTool()})
	h := &httpHandler{srv: s, opts: HTTPOptions{Token: "secret"}}
	ts := httptest.NewServer(h)
	defer ts.Close()

	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`

	// missing token
	resp := postJSON(t, ts.URL, init, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 without token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// bad origin
	resp = postJSON(t, ts.URL, init, map[string]string{"Authorization": "Bearer secret", "Origin": "https://evil.example"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403 for foreign origin, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// good initialize
	resp = postJSON(t, ts.URL, init, map[string]string{"Authorization": "Bearer secret"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, ok := m["result"].(map[string]any)["protocolVersion"]; !ok {
		t.Errorf("initialize result missing protocolVersion: %v", m)
	}

	// notification -> 202
	resp = postJSON(t, ts.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, map[string]string{"Authorization": "Bearer secret"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("want 202 for notification, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// GET is not offered
	req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("want 405 for GET, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// legacy batch
	resp = postJSON(t, ts.URL,
		`[{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
		map[string]string{"Authorization": "Bearer secret"})
	var batch []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&batch); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(batch) != 1 {
		t.Fatalf("batch should yield 1 reply, got %d", len(batch))
	}
}

func TestHTTPOriginLocalhostAllowed(t *testing.T) {
	s := New("test", "1.0", nil)
	h := &httpHandler{srv: s, opts: HTTPOptions{}}
	ts := httptest.NewServer(h)
	defer ts.Close()
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	resp := postJSON(t, ts.URL, body, map[string]string{"Origin": "http://localhost:3000"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("localhost origin should pass, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// A batch with only notifications has no reply body.
func TestHTTPBatchOnlyNotifications(t *testing.T) {
	s := New("test", "1.0", nil)
	h := &httpHandler{srv: s, opts: HTTPOptions{}}
	ts := httptest.NewServer(h)
	defer ts.Close()
	resp := postJSON(t, ts.URL, `[{"jsonrpc":"2.0","method":"notifications/initialized"}]`, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("want 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}
