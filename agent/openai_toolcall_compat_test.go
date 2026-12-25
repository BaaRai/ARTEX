package agent

import (
	"encoding/json"
	"fmt"
	"testing"
)

type decodedChoice struct {
	FinishReason string `json:"finish_reason"`
	Message      struct {
		Content   string           `json:"content"`
		ToolCalls []compatToolCall `json:"tool_calls"`
	} `json:"message"`
	Delta struct {
		Content   string           `json:"content"`
		ToolCalls []compatToolCall `json:"tool_calls"`
	} `json:"delta"`
}

func decodeNormalizedChoice(t *testing.T, raw []byte) decodedChoice {
	t.Helper()
	var resp struct {
		Choices []decodedChoice `json:"choices"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal normalized response: %v\nraw=%s", err, string(raw))
	}
	if len(resp.Choices) != 1 {
		t.Fatalf("choices len=%d, want 1", len(resp.Choices))
	}
	return resp.Choices[0]
}

func TestNormalizeToolCallsQwen3XML(t *testing.T) {
	body := `{"id":"chatcmpl-1","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Checking the file.\n<tool_call>\n<function=read_file>\n<parameter=path>/tmp/config.yaml</parameter>\n<parameter=limit>50</parameter>\n<parameter=raw>true</parameter>\n<parameter=meta>{\"k\":\"v\"}</parameter>\n</function>\n</tool_call>"}}]}`
	out, changed := normalizeOpenAIContentJSON([]byte(body), "message")
	if !changed {
		t.Fatal("expected qwen3_xml inline tool_call to be normalized")
	}
	ch := decodeNormalizedChoice(t, out)
	if ch.FinishReason != "tool_calls" {
		t.Fatalf("finish_reason=%q, want tool_calls", ch.FinishReason)
	}
	if ch.Message.Content != "Checking the file." {
		t.Fatalf("content=%q, want cleaned prose", ch.Message.Content)
	}
	if len(ch.Message.ToolCalls) != 1 {
		t.Fatalf("tool_calls len=%d, want 1", len(ch.Message.ToolCalls))
	}
	tc := ch.Message.ToolCalls[0]
	if tc.Type != "function" || tc.ID == "" || tc.Function.Name != "read_file" {
		t.Fatalf("unexpected tool_call: %+v", tc)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(tc.Function.Arguments), &args); err != nil {
		t.Fatalf("arguments not valid JSON: %v (%q)", err, tc.Function.Arguments)
	}
	if args["path"] != "/tmp/config.yaml" || args["limit"] != float64(50) || args["raw"] != true {
		t.Fatalf("unexpected args: %#v", args)
	}
}

func TestNormalizeToolCallsJinjaStructuredAndInline(t *testing.T) {
	t.Run("structured object arguments and missing type/id", func(t *testing.T) {
		body := `{"id":"chatcmpl-2","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"list_goals","arguments":{"state":"open","limit":20}}}]}}]}`
		out, changed := normalizeOpenAIContentJSON([]byte(body), "message")
		if !changed {
			t.Fatal("expected structured tool_call with object arguments to be normalized")
		}
		ch := decodeNormalizedChoice(t, out)
		if len(ch.Message.ToolCalls) != 1 {
			t.Fatalf("tool_calls len=%d, want 1", len(ch.Message.ToolCalls))
		}
		tc := ch.Message.ToolCalls[0]
		if tc.Type != "function" || tc.ID == "" || tc.Function.Name != "list_goals" {
			t.Fatalf("unexpected tool_call: %+v", tc)
		}
		if !json.Valid([]byte(tc.Function.Arguments)) {
			t.Fatalf("arguments invalid JSON: %q", tc.Function.Arguments)
		}
	})

	t.Run("inline jinja JSON-in-XML fallback with trailing comma and fence", func(t *testing.T) {
		rawContent := "<tool_call>\n\x60\x60\x60json\n{\"name\": \"graph_overview\", \"arguments\": {\"compact\": true,},}\n\x60\x60\x60\n</tool_call>"
		enc, _ := json.Marshal(rawContent)
		body := fmt.Sprintf(`{"id":"chatcmpl-3","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, string(enc))
		out, changed := normalizeOpenAIContentJSON([]byte(body), "message")
		if !changed {
			t.Fatal("expected inline jinja tool_call to be normalized")
		}
		ch := decodeNormalizedChoice(t, out)
		if ch.FinishReason != "tool_calls" || len(ch.Message.ToolCalls) != 1 {
			t.Fatalf("unexpected choice: %+v", ch)
		}
		if ch.Message.ToolCalls[0].Function.Name != "graph_overview" {
			t.Fatalf("name=%q, want graph_overview", ch.Message.ToolCalls[0].Function.Name)
		}
		if !json.Valid([]byte(ch.Message.ToolCalls[0].Function.Arguments)) {
			t.Fatalf("arguments invalid JSON: %q", ch.Message.ToolCalls[0].Function.Arguments)
		}
	})

	t.Run("SSE delta with object arguments and missing type", func(t *testing.T) {
		frame := []byte(`data: {"id":"chatcmpl-4","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"node_detail","arguments":{"id":42}}}]}}]}` + "\n")
		out := transformOpenAISSEDataLines([][]byte{frame})
		var env struct {
			Choices []decodedChoice `json:"choices"`
		}
		payload := out[len("data: "):]
		if err := json.Unmarshal(payload, &env); err != nil {
			t.Fatalf("unmarshal SSE delta: %v\nraw=%s", err, string(out))
		}
		tc := env.Choices[0].Delta.ToolCalls[0]
		if tc.Type != "function" || tc.Function.Arguments != `{"id":42}` {
			t.Fatalf("unexpected delta tool_call: %+v", tc)
		}
	})

	t.Run("plain prose mentioning tool_call is untouched", func(t *testing.T) {
		body := `{"id":"chatcmpl-5","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"The server uses <tool_call> tags for local models."}}]}`
		_, changed := normalizeOpenAIContentJSON([]byte(body), "message")
		if changed {
			t.Fatal("plain prose mentioning <tool_call> should not be modified")
		}
	})
}

// TestToolCallParseErrorRateUnderTwoPercent runs a 50-case corpus of edge and
// malformed payloads across both vLLM qwen3_xml and llama-server --jinja formats
// and verifies the parse error rate stays strictly below 2%.
func TestToolCallParseErrorRateUnderTwoPercent(t *testing.T) {
	type tc struct {
		name     string
		body     string
		wantName string
	}
	var cases []tc

	for i := range 25 {
		var content string
		switch i % 5 {
		case 0:
			content = fmt.Sprintf("<tool_call>\n<function=tool_%d>\n<parameter=id>%d</parameter>\n</function>\n</tool_call>", i, i)
		case 1:
			content = fmt.Sprintf("<tool_call>\n<function=tool_%d>\n<parameter=q>hello world</parameter>\n</function>", i)
		case 2:
			content = fmt.Sprintf("<tool_call><function = \"tool_%d\"><parameter = 'items'>[1,2,3]</parameter></function></tool_call>", i)
		case 3:
			content = fmt.Sprintf("Next step:\n<function=tool_%d>\n<parameter=flag>false</parameter>\n</function>", i)
		case 4:
			content = fmt.Sprintf("<tool_call>\n<function=tool_%d>\n<parameter=body>\nline1\nline2\n</parameter>\n</function>\n</tool_call>", i)
		}
		encContent, _ := json.Marshal(content)
		cases = append(cases, tc{
			name:     fmt.Sprintf("qwen3_xml_%d", i),
			body:     fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, string(encContent)),
			wantName: fmt.Sprintf("tool_%d", i),
		})
	}

	for i := range 25 {
		var body string
		switch i % 5 {
		case 0:
			body = fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"jinja_%d","arguments":{"k":%d}}}]}}]}`, i, i)
		case 1:
			body = fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"jinja_%d","arguments":null}}]}}]}`, i)
		case 2:
			body = fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"c2","type":"function","function":{"name":"jinja_%d","arguments":"{\"a\": 1,}"}}]}}]}`, i)
		case 3:
			c, _ := json.Marshal(fmt.Sprintf("<tool_call>{\"name\":\"jinja_%d\",\"parameters\":{\"x\":true}}</tool_call>", i))
			body = fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, string(c))
		case 4:
			c, _ := json.Marshal(fmt.Sprintf("<tool_call>{\"name\":\"jinja_%d\",\"arguments\":\"{\\\"n\\\":%d}\"}", i, i))
			body = fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, string(c))
		}
		cases = append(cases, tc{
			name:     fmt.Sprintf("jinja_%d", i),
			body:     body,
			wantName: fmt.Sprintf("jinja_%d", i),
		})
	}

	failures := 0
	for _, c := range cases {
		out, _ := normalizeOpenAIContentJSON([]byte(c.body), "message")
		ch := decodeNormalizedChoice(t, out)
		if len(ch.Message.ToolCalls) == 0 || ch.Message.ToolCalls[0].Function.Name != c.wantName || !json.Valid([]byte(ch.Message.ToolCalls[0].Function.Arguments)) {
			failures++
			t.Logf("case %s failed: got %+v", c.name, ch.Message.ToolCalls)
		}
	}
	rate := float64(failures) / float64(len(cases)) * 100.0
	if rate >= 2.0 {
		t.Fatalf("tool-call parse error rate %.2f%% (%d/%d) >= 2.0%%", rate, failures, len(cases))
	}
}
