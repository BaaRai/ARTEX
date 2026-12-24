package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ToolCallInspection summarizes whether an OpenAI-compatible response attempted
// one or more tool calls and whether Phase 3's compatibility normalizer parsed
// them into valid function calls with valid JSON arguments.
type ToolCallInspection struct {
	Attempted   bool   `json:"attempted"`
	ParsedCount int    `json:"parsed_count"`
	Repaired    bool   `json:"repaired"`
	ParseError  bool   `json:"parse_error"`
	ErrorReason string `json:"error_reason,omitempty"`
}

// InspectOpenAIToolCallBody inspects a raw OpenAI-compatible JSON or SSE
// response body by running it through Phase 3's normalizeOpenAIContentJSON /
// normalizeOpenAIChoiceToolCalls pipeline and verifying the resulting tool calls.
// Strictly read-only: never mutates the caller's slice.
func InspectOpenAIToolCallBody(raw []byte) ToolCallInspection {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ToolCallInspection{}
	}

	payload := trimmed
	if isSSEPayload(trimmed) {
		assembled, ok := assembleSSEChatResponse(trimmed)
		if !ok {
			if hasToolCallMarkers(string(trimmed)) {
				return ToolCallInspection{
					Attempted:   true,
					ParseError:  true,
					ErrorReason: "malformed_sse_stream",
				}
			}
			return ToolCallInspection{}
		}
		payload = assembled
	}

	var preRoot struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(payload, &preRoot); err != nil {
		if hasToolCallMarkers(string(payload)) {
			return ToolCallInspection{
				Attempted:   true,
				ParseError:  true,
				ErrorReason: "malformed_response_json",
			}
		}
		return ToolCallInspection{}
	}

	attempted := false
	for _, ch := range preRoot.Choices {
		if ch.FinishReason == "tool_calls" {
			attempted = true
		}
		if !isJSONNullOrEmptyArray(ch.Message.ToolCalls) {
			attempted = true
		}
		if len(ch.Message.Content) > 0 && hasInlineToolCallTag(string(ch.Message.Content)) {
			attempted = true
		}
	}
	if !attempted {
		return ToolCallInspection{}
	}

	// Run Phase 3's exact compatibility normalizer (structured repair + inline
	// Qwen3 XML / Jinja JSON-in-XML extraction).
	normalized, repaired := normalizeOpenAIContentJSON(payload, "message")

	var postRoot struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   string            `json:"content"`
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(normalized, &postRoot); err != nil {
		return ToolCallInspection{
			Attempted:   true,
			Repaired:    repaired,
			ParseError:  true,
			ErrorReason: "normalized_response_decode_failed",
		}
	}

	parsedCount := 0
	for _, ch := range postRoot.Choices {
		if hasInlineToolCallTag(ch.Message.Content) {
			return ToolCallInspection{
				Attempted:   true,
				ParsedCount: parsedCount,
				Repaired:    repaired,
				ParseError:  true,
				ErrorReason: "unextracted_inline_tool_call_markup",
			}
		}
		for i, rawTC := range ch.Message.ToolCalls {
			var tc struct {
				Function struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				} `json:"function"`
			}
			if err := json.Unmarshal(rawTC, &tc); err != nil {
				return ToolCallInspection{
					Attempted:   true,
					ParsedCount: parsedCount,
					Repaired:    repaired,
					ParseError:  true,
					ErrorReason: fmt.Sprintf("tool_call_%d_invalid_object", i),
				}
			}
			if strings.TrimSpace(tc.Function.Name) == "" {
				return ToolCallInspection{
					Attempted:   true,
					ParsedCount: parsedCount,
					Repaired:    repaired,
					ParseError:  true,
					ErrorReason: fmt.Sprintf("tool_call_%d_empty_name", i),
				}
			}
			if !validToolCallArguments(tc.Function.Arguments) {
				return ToolCallInspection{
					Attempted:   true,
					ParsedCount: parsedCount,
					Repaired:    repaired,
					ParseError:  true,
					ErrorReason: fmt.Sprintf("tool_call_%d_invalid_arguments_json", i),
				}
			}
			parsedCount++
		}
	}

	if parsedCount == 0 {
		return ToolCallInspection{
			Attempted:   true,
			Repaired:    repaired,
			ParseError:  true,
			ErrorReason: "zero_tool_calls_parsed",
		}
	}
	return ToolCallInspection{
		Attempted:   true,
		ParsedCount: parsedCount,
		Repaired:    repaired,
		ParseError:  false,
	}
}

func validToolCallArguments(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return false
	}
	if t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return false
		}
		return json.Valid([]byte(strings.TrimSpace(s)))
	}
	return json.Valid(t)
}

func hasInlineToolCallTag(s string) bool {
	return strings.Contains(s, "<tool_call") || strings.Contains(s, "<function=")
}

func hasToolCallMarkers(s string) bool {
	return hasInlineToolCallTag(s) || strings.Contains(s, `"tool_calls"`)
}

func isSSEPayload(b []byte) bool {
	return bytes.HasPrefix(b, []byte("data:")) || bytes.Contains(b, []byte("\ndata:"))
}

// assembleSSEChatResponse folds OpenAI SSE delta frames into a single complete
// chat-completion JSON object so normalizeOpenAIContentJSON can inspect it.
func assembleSSEChatResponse(raw []byte) ([]byte, bool) {
	type accCall struct {
		id   string
		typ  string
		name string
		args strings.Builder
	}
	var content strings.Builder
	var finishReason string
	calls := map[int]*accCall{}
	sawFrame := false

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		sawFrame = true
		if len(chunk.Choices) == 0 {
			continue
		}
		ch := chunk.Choices[0]
		if ch.FinishReason != "" {
			finishReason = ch.FinishReason
		}
		if ch.Delta.Content != "" {
			content.WriteString(ch.Delta.Content)
		}
		for _, tc := range ch.Delta.ToolCalls {
			acc, ok := calls[tc.Index]
			if !ok {
				acc = &accCall{}
				calls[tc.Index] = acc
			}
			if tc.ID != "" {
				acc.id = tc.ID
			}
			if tc.Type != "" {
				acc.typ = tc.Type
			}
			if tc.Function.Name != "" {
				acc.name += tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				acc.args.WriteString(tc.Function.Arguments)
			}
		}
	}
	if !sawFrame {
		return nil, false
	}

	indices := make([]int, 0, len(calls))
	for idx := range calls {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	tcList := make([]compatToolCall, 0, len(indices))
	for _, idx := range indices {
		acc := calls[idx]
		tcList = append(tcList, compatToolCall{
			ID:   acc.id,
			Type: acc.typ,
			Function: compatToolFunction{
				Name:      acc.name,
				Arguments: acc.args.String(),
			},
		})
	}

	msg := map[string]any{
		"role":    "assistant",
		"content": content.String(),
	}
	if len(tcList) > 0 {
		msg["tool_calls"] = tcList
	}
	out := map[string]any{
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       msg,
				"finish_reason": finishReason,
			},
		},
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, false
	}
	return b, true
}
