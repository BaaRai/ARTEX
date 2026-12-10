package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func echoTool() Tool {
	return Tool{
		Name: "echo", Description: "echo the input", Schema: obj(map[string]any{"text": str("text to echo")}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var a struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(raw, &a)
			return a.Text, nil
		},
	}
}

func TestStdioHandshakeListAndCall(t *testing.T) {
	s := New("test", "1.0", []Tool{echoTool()})
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"bogus"}`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
		`not json`,
	}
	var out bytes.Buffer
	if err := s.ServeStdio(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var got []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad response line %q: %v", line, err)
		}
		got = append(got, m)
	}
	// 8 input frames: notification has no reply; everything else does.
	if len(got) != 7 {
		t.Fatalf("want 7 responses, got %d: %v", len(got), got)
	}
	if res := got[0]["result"].(map[string]any); res["protocolVersion"] != "2025-06-18" {
		t.Errorf("protocol version not echoed: %v", res)
	}
	tools := got[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("want 1 tool, got %v", tools)
	}
	call := got[2]["result"].(map[string]any)
	content := call["content"].([]any)[0].(map[string]any)
	if content["text"] != "hi" || call["isError"] != false {
		t.Errorf("unexpected call result: %v", call)
	}
	if e := got[3]["error"].(map[string]any); e["code"] != float64(-32602) {
		t.Errorf("unknown tool should be -32602, got %v", e)
	}
	if e := got[4]["error"].(map[string]any); e["code"] != float64(-32601) {
		t.Errorf("unknown method should be -32601, got %v", e)
	}
	if _, ok := got[5]["result"]; !ok {
		t.Errorf("ping should return an empty result: %v", got[5])
	}
	if e := got[6]["error"].(map[string]any); e["code"] != float64(-32700) {
		t.Errorf("bad json should be -32700, got %v", e)
	}
}

func TestToolErrorBecomesResult(t *testing.T) {
	s := New("test", "1.0", []Tool{{
		Name: "fail", Description: "always fails", Schema: obj(nil),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			return "", ToolError("boom")
		},
	}})
	var out bytes.Buffer
	frame := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"fail"}}` + "\n"
	if err := s.ServeStdio(context.Background(), strings.NewReader(frame), &out); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &m); err != nil {
		t.Fatal(err)
	}
	res := m["result"].(map[string]any)
	if res["isError"] != true {
		t.Errorf("handler error must be an isError result, got %v", res)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "boom") {
		t.Errorf("error text missing: %q", text)
	}
}

// Strict JSON Schema validators (OpenAI-style hosts) reject "properties": null,
// so a no-argument tool must serialize properties as an empty object.
func TestNoArgToolSchemaHasEmptyProperties(t *testing.T) {
	b, err := json.Marshal(obj(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"properties":{}`) {
		t.Fatalf("no-arg schema must have an empty properties object, got %s", b)
	}
	if strings.Contains(string(b), `"properties":null`) {
		t.Fatalf("properties must never be null: %s", b)
	}
}
