package llmrec

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestCaptureDetectToolCallFormat(t *testing.T) {
	tests := []struct {
		name string
		body string
		want ToolCallWireFormat
	}{
		{
			name: "plain text",
			body: `{"choices":[{"message":{"content":"hello"}}]}`,
			want: ToolCallFormatNone,
		},
		{
			name: "openai structured",
			body: `{"choices":[{"message":{"tool_calls":[{"id":"c1","type":"function","function":{"name":"ls","arguments":"{}"}}]}}]}`,
			want: ToolCallFormatOpenAI,
		},
		{
			name: "vllm qwen3_xml",
			body: `{"choices":[{"message":{"content":"<tool_call><function=ls><parameter=path>.</parameter></function></tool_call>"}}]}`,
			want: ToolCallFormatQwen3XML,
		},
		{
			name: "llama-server jinja json-in-xml",
			body: `{"choices":[{"message":{"content":"<tool_call>{\"name\":\"ls\",\"arguments\":{}}</tool_call>"}}]}`,
			want: ToolCallFormatJinjaJSON,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, cap := NewCapture(context.Background())
			rc := cap.TeeResponse(200, io.NopCloser(strings.NewReader(tc.body)))
			raw, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("read tee: %v", err)
			}
			if string(raw) != tc.body {
				t.Fatalf("raw stream altered: got %q, want %q", string(raw), tc.body)
			}
			if got := cap.DetectToolCallFormat(); got != tc.want {
				t.Fatalf("DetectToolCallFormat()=%q, want %q", got, tc.want)
			}
			if cap.RawResponse() != tc.body {
				t.Fatalf("RawResponse mutated: got %q", cap.RawResponse())
			}
		})
	}
}
