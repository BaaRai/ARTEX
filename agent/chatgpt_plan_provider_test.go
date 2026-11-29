package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/chatgptplan"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestChatGPTPlanBridgeReplay(t *testing.T) {
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		var body struct {
			Input           []json.RawMessage `json:"input"`
			MaxOutputTokens json.RawMessage   `json:"max_output_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if len(body.MaxOutputTokens) != 0 {
			t.Error("unexpected output cap on wire")
		}
		if n == 2 {
			raw, _ := json.Marshal(body.Input)
			for _, v := range []string{`"encrypted_content":"opaque"`, `"namespace":"artex"`, `"call_id":"c1"`, `"call_id":"c2"`, `"function_call_output"`, `Tool execution error:\nfailed`} {
				if !strings.Contains(string(raw), v) {
					t.Errorf("replay missing %s: %s", v, raw)
				}
			}
		}
		events := []string{`{"type":"response.output_item.added","output_index":0,"item":{"id":"a"}}`, `{"type":"response.output_item.added","output_index":1,"item":{"id":"b"}}`, `{"type":"response.function_call_arguments.delta","output_index":0,"item_id":"a","delta":"{"}`, `{"type":"response.function_call_arguments.delta","output_index":1,"item_id":"b","delta":"{"}`}
		if n == 1 {
			events = append(events, `{"type":"response.completed","response":{"status":"completed","output":[{"type":"reasoning","id":"r","encrypted_content":"opaque"},{"type":"function_call","id":"a","namespace":"artex","name":"read","arguments":"{\"n\":1}","call_id":"c1"},{"type":"function_call","id":"b","namespace":"artex","name":"read","arguments":"{\"n\":2}","call_id":"c2"}]}}`)
		} else {
			events = append(events, `{"type":"response.completed","response":{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}]}}`)
		}
		for _, e := range events {
			fmt.Fprintf(w, "data: %s\n\n", e)
		}
	}))
	defer s.Close()
	p := ChatGPTPlanProvider{Client: chatgptplan.Client{Endpoint: s.URL, HTTPClient: s.Client()}, Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) { return "test", nil }}
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("go")}, MaxTokens: 32768, Tools: []llm.ToolSchema{{Name: "read", InputSchema: map[string]any{"type": "object"}}}}
	acc := llm.NewAccumulator()
	for e, err := range p.Stream(context.Background(), req) {
		if err != nil {
			t.Fatal(err)
		}
		acc.Add(e)
	}
	msg := acc.Message()
	uses := msg.ToolUses()
	if len(uses) != 2 || string(uses[0].Input) != `{"n":1}` || string(uses[1].Input) != `{"n":2}` {
		t.Fatalf("calls: %+v", uses)
	}
	// Exercise the same JSON persistence used by transcript records.
	wire, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	var saved llm.Message
	if err = json.Unmarshal(wire, &saved); err != nil {
		t.Fatal(err)
	}
	req.Messages = append(req.Messages, saved, llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("c1", "one", false), llm.ToolResultText("c2", "failed", true)}})
	got, _, _, err := p.Complete(context.Background(), req)
	if err != nil || got.Text() != "done" {
		t.Fatalf("completion: %+v %v", got, err)
	}
	req.Messages = req.Messages[:2]
	if _, _, _, err = p.Complete(context.Background(), req); err == nil {
		t.Fatal("accepted orphaned calls")
	}
	if n != 2 {
		t.Fatal("invalid replay reached server")
	}
}
func TestChatGPTPlanBridgeIncompleteDoesNotEmitTools(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"a\"}}\n\ndata: {\"type\":\"response.incomplete\",\"response\":{}}\n\n")
	}))
	defer s.Close()
	p := ChatGPTPlanProvider{Client: chatgptplan.Client{Endpoint: s.URL, HTTPClient: s.Client()}, Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) { return "test", nil }}
	count := 0
	gotErr := false
	for e, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			gotErr = true
		} else {
			count++
			if e.Type == llm.SEToolUseStart {
				t.Fatal("partial tool emitted")
			}
		}
	}
	if !gotErr || count != 0 {
		t.Fatalf("error=%v events=%d", gotErr, count)
	}
}

func TestChatGPTPlanBridgeRejectsCorruptAndUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name string
		msgs []llm.Message
	}{
		{"orphan carrier", []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockRedactedThinking, Data: planCarrier + `{"type":"function_call","namespace":"artex","name":"read","call_id":"c","arguments":"{}"}`}}}}},
		{"foreign opaque", []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockRedactedThinking, Data: "other"}}}}},
		{"orphan result", []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("c", "result", false)}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := planInput(llm.CompletionRequest{Messages: tc.msgs}, "account-a"); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"computer_call\"}]}}\n\n")
	}))
	defer s.Close()
	p := ChatGPTPlanProvider{Client: chatgptplan.Client{Endpoint: s.URL, HTTPClient: s.Client()}, Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) { return "test", nil }}
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err == nil {
			t.Fatalf("unexpected event: %+v", ev)
		}
	}
}

func TestChatGPTPlanBridgeRejectsUnsupportedOverrides(t *testing.T) {
	p := ChatGPTPlanProvider{Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) {
		t.Fatal("token callback reached for invalid request")
		return "", nil
	}}
	for _, req := range []llm.CompletionRequest{{MaxTokens: -1}, {Thinking: "enabled"}} {
		if _, _, _, err := p.Complete(context.Background(), req); err == nil {
			t.Fatalf("accepted unsupported request: %+v", req)
		}
	}
}

func TestChatGPTPlanBridgeCompactionThinkingOmitted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if _, ok := body["max_output_tokens"]; ok {
			t.Error("compaction cap sent")
		}
		if _, ok := body["thinking"]; ok {
			t.Error("thinking override sent")
		}
		if _, ok := body["reasoning"]; ok {
			t.Error("reasoning override sent")
		}
		fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n")
	}))
	defer server.Close()
	p := ChatGPTPlanProvider{Client: chatgptplan.Client{Endpoint: server.URL, HTTPClient: server.Client()}, Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) { return "test", nil }}
	for _, req := range []llm.CompletionRequest{{Thinking: "disabled", MaxTokens: 8000}, {MaxTokens: 1500}, {MaxTokens: 1234, Tools: []llm.ToolSchema{{Name: "read", InputSchema: map[string]any{"type": "object"}}}}} {
		if _, _, _, err := p.Complete(context.Background(), req); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChatGPTPlanBridgeNormaSession(t *testing.T) {
	for _, scenario := range []string{"replay", "interrupted", "refusal"} {
		t.Run(scenario, func(t *testing.T) {
			requests, executions := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				var body struct {
					Input []json.RawMessage `json:"input"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				if requests == 2 {
					raw, _ := json.Marshal(body.Input)
					for _, want := range []string{`"encrypted_content":"opaque"`, `"namespace":"artex"`, `"call_id":"call-1"`, `"type":"function_call_output"`, `"output":"tool result"`} {
						if !strings.Contains(string(raw), want) {
							t.Errorf("replay missing %s: %s", want, raw)
						}
					}
					fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"done\"}]}]}}\n\n")
					return
				}
				if scenario == "interrupted" {
					fmt.Fprint(w, "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"a\"}}\n\n")
					return
				}
				output := `[{"type":"reasoning","id":"r","encrypted_content":"opaque"},{"type":"function_call","id":"a","namespace":"artex","name":"read","arguments":"{}","call_id":"call-1"}]`
				if scenario == "refusal" {
					output = `[{"type":"function_call","id":"a","namespace":"artex","name":"read","arguments":"{}","call_id":"call-1"},{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"Cannot help."}]}]`
				}
				fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":%s}}\n\n", output)
			}))
			defer server.Close()
			p := &ChatGPTPlanProvider{Client: chatgptplan.Client{Endpoint: server.URL, HTTPClient: server.Client()}, Model: "test", AccountID: "account-a", Token: func(context.Context) (string, error) { return "test", nil }}
			probe := tool.Build(tool.Spec{Name: "read", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
				executions++
				return tool.Text("tool result"), nil
			}})
			opts := agentcore.Options{Provider: p, Tools: []tool.CoreTool{probe}, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}
			if scenario == "refusal" {
				msg, stop, _, err := p.Complete(context.Background(), llm.CompletionRequest{Tools: []llm.ToolSchema{{Name: "read", InputSchema: map[string]any{"type": "object"}}}})
				if err != nil || stop != "refusal" || msg.Text() != "Cannot help." || len(msg.ToolUses()) != 0 {
					t.Fatalf("refusal: msg=%+v stop=%s err=%v", msg, stop, err)
				}
				requests = 0
			}
			text, err := agentcore.Run(context.Background(), opts, "go")
			switch scenario {
			case "replay":
				if err != nil || text != "done" || requests != 2 || executions != 1 {
					t.Fatalf("text=%q err=%v requests=%d executions=%d", text, err, requests, executions)
				}
			case "interrupted":
				if err == nil || executions != 0 || requests != 1 {
					t.Fatalf("err=%v requests=%d executions=%d", err, requests, executions)
				}
			case "refusal":
				if executions != 0 || requests != 1 {
					t.Fatalf("text=%q err=%v requests=%d executions=%d", text, err, requests, executions)
				}
			}
		})
	}
}

func TestChatGPTPlanBridgeRejectsCrossAccountReplay(t *testing.T) {
	called := false
	p := ChatGPTPlanProvider{Model: "test", AccountID: "account-b", Token: func(context.Context) (string, error) { called = true; return "test", nil }}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockRedactedThinking, Data: planAccountCarrier("account-a") + `{"type":"reasoning","encrypted_content":"private"}`}}}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{msg}}); err == nil {
		t.Fatal("accepted another account's carrier")
	}
	if called {
		t.Fatal("token callback reached for cross-account replay")
	}
}
