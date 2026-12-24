package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type compatToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function compatToolFunction `json:"function"`
}

type compatToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// normalizeOpenAIChoiceToolCalls hardens OpenAI-compatible tool-call payloads
// from local servers (vLLM --tool-call-parser qwen3_xml and llama-server --jinja).
//
// It performs two behavior-preserving normalizations:
//  1. Structured tool_calls: ensures type="function", non-empty id (for complete
//     messages), JSON-stringified function.arguments (converting raw JSON objects/
//     arrays or null/empty arguments), and repairs common edge formatting
//     (markdown fences, trailing commas) on complete messages.
//  2. Inline <tool_call> fallback (complete messages only, when tool_calls is
//     absent/empty): extracts tool calls leaked into message.content in either
//     Qwen3 XML (<function=name><parameter=k>v</parameter></function>) or
//     Jinja/Hermes JSON-in-XML ({"name":..., "arguments":...}) format, promotes
//     them into message.tool_calls, and updates finish_reason to "tool_calls"
//     when it was "stop" or empty.
func normalizeOpenAIChoiceToolCalls(choice map[string]json.RawMessage, fields map[string]json.RawMessage, isDelta bool) bool {
	changed := false

	if tcRaw, ok := fields["tool_calls"]; ok && !isJSONNullOrEmptyArray(tcRaw) {
		if norm, tcChanged := normalizeStructuredToolCalls(tcRaw, isDelta); tcChanged {
			fields["tool_calls"] = norm
			changed = true
		}
		return changed
	}

	// Inline <tool_call> extraction applies only to complete non-streaming
	// messages that did not already produce structured tool_calls.
	if isDelta {
		return changed
	}
	contentRaw, ok := fields["content"]
	if !ok {
		return changed
	}
	var content string
	if err := json.Unmarshal(contentRaw, &content); err != nil {
		return changed
	}
	if !strings.Contains(content, "<tool_call") && !strings.Contains(content, "<function=") {
		return changed
	}
	cleanContent, calls, extracted := extractInlineToolCalls(content)
	if !extracted || len(calls) == 0 {
		return changed
	}
	tcEncoded, err := json.Marshal(calls)
	if err != nil {
		return changed
	}
	contentEncoded, err := json.Marshal(cleanContent)
	if err != nil {
		return changed
	}
	fields["tool_calls"] = tcEncoded
	fields["content"] = contentEncoded

	// Promote finish_reason from "stop"/null/empty to "tool_calls" so callers
	// execute the extracted tool calls.
	if shouldPromoteFinishReason(choice["finish_reason"]) {
		if fr, err := json.Marshal("tool_calls"); err == nil {
			choice["finish_reason"] = fr
		}
	}
	return true
}

func isJSONNullOrEmptyArray(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return true
	}
	if t[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(t, &arr); err == nil && len(arr) == 0 {
			return true
		}
	}
	return false
}

func shouldPromoteFinishReason(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return true
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return false
	}
	return s == "" || s == "stop"
}

func normalizeStructuredToolCalls(raw json.RawMessage, isDelta bool) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw, false
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil || len(items) == 0 {
		return raw, false
	}
	changed := false
	for i := range items {
		item := items[i]
		fnRaw, hasFn := item["function"]
		if !hasFn {
			continue
		}
		var fn map[string]json.RawMessage
		if err := json.Unmarshal(fnRaw, &fn); err != nil || fn == nil {
			continue
		}
		fnChanged := false

		// Ensure type="function" when missing/empty (on deltas only when name is present).
		var fnName string
		if nameRaw, ok := fn["name"]; ok {
			_ = json.Unmarshal(nameRaw, &fnName)
		}
		if (!isDelta || strings.TrimSpace(fnName) != "") && isMissingOrEmptyJSONString(item["type"]) {
			if enc, err := json.Marshal("function"); err == nil {
				item["type"] = enc
				changed = true
			}
		}

		// Ensure non-empty id on complete messages.
		if !isDelta && isMissingOrEmptyJSONString(item["id"]) {
			if enc, err := json.Marshal(fmt.Sprintf("call_compat_%d", i)); err == nil {
				item["id"] = enc
				changed = true
			}
		}

		// Normalize function.arguments.
		if argsRaw, hasArgs := fn["arguments"]; hasArgs {
			at := bytes.TrimSpace(argsRaw)
			switch {
			case len(at) == 0 || bytes.Equal(at, []byte("null")):
				if !isDelta {
					fn["arguments"] = json.RawMessage(`"{}"`)
					fnChanged = true
				}
			case at[0] == '{' || at[0] == '[':
				// Server emitted a raw JSON object/array instead of a JSON string.
				var compact bytes.Buffer
				if err := json.Compact(&compact, at); err == nil {
					if enc, err := json.Marshal(compact.String()); err == nil {
						fn["arguments"] = enc
						fnChanged = true
					}
				}
			case at[0] == '"' && !isDelta:
				var s string
				if err := json.Unmarshal(at, &s); err == nil {
					if repaired, ok := repairToolCallArgumentsJSON(s); ok && repaired != s {
						if enc, err := json.Marshal(repaired); err == nil {
							fn["arguments"] = enc
							fnChanged = true
						}
					}
				}
			}
		} else if !isDelta {
			fn["arguments"] = json.RawMessage(`"{}"`)
			fnChanged = true
		}

		if fnChanged {
			if encFn, err := json.Marshal(fn); err == nil {
				item["function"] = encFn
				changed = true
			}
		}
		items[i] = item
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(items)
	if err != nil {
		return raw, false
	}
	return out, true
}

func isMissingOrEmptyJSONString(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return true
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return false
	}
	return strings.TrimSpace(s) == ""
}

var (
	reTrailingComma = regexp.MustCompile(`,\s*([}\]])`)
	reToolCallBlock = regexp.MustCompile(`(?is)<tool_call\b[^>]*>(.*?)(?:</tool_call>|$)`)
	reQwen3Function = regexp.MustCompile(`(?is)<function\s*=\s*["']?([A-Za-z0-9_.:-]+)["']?\s*>(.*?)(?:</function>|$)`)
	reQwen3Param    = regexp.MustCompile(`(?is)<parameter\s*=\s*["']?([A-Za-z0-9_.:-]+)["']?\s*>(.*?)</parameter>`)
)

// repairToolCallArgumentsJSON normalizes common malformed JSON argument strings
// emitted by local LLM servers: empty/whitespace strings, markdown code fences,
// and trailing commas before '}' or ']'. Returns (repaired, true) only when the
// result is valid JSON.
func repairToolCallArgumentsJSON(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "{}", true
	}
	if json.Valid([]byte(trimmed)) {
		return trimmed, true
	}
	cleaned := stripMarkdownCodeFence(trimmed)
	if json.Valid([]byte(cleaned)) {
		return cleaned, true
	}
	noTrailing := reTrailingComma.ReplaceAllString(cleaned, "$1")
	if json.Valid([]byte(noTrailing)) {
		return noTrailing, true
	}
	return s, false
}

func stripMarkdownCodeFence(s string) string {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "```") {
		return t
	}
	if nl := strings.IndexByte(t, '\n'); nl >= 0 {
		t = t[nl+1:]
	} else {
		return t
	}
	t = strings.TrimSpace(t)
	t = strings.TrimSuffix(t, "```")
	return strings.TrimSpace(t)
}

// extractInlineToolCalls parses inline tool calls from message.content for both
// vLLM qwen3_xml and llama-server --jinja (Hermes JSON-in-XML) formats.
// Unparseable blocks are left intact in content so normal prose mentioning
// <tool_call> is not corrupted.
func extractInlineToolCalls(content string) (string, []compatToolCall, bool) {
	matches := reToolCallBlock.FindAllStringSubmatchIndex(content, -1)
	if len(matches) == 0 {
		// Also tolerate bare <function=name>...</function> without outer <tool_call>
		// when vLLM/Qwen3 omits the outer wrapper.
		if calls, cleaned, ok := extractBareQwen3Functions(content); ok {
			return cleaned, calls, true
		}
		return content, nil, false
	}

	var calls []compatToolCall
	var rebuilt strings.Builder
	last := 0
	for _, m := range matches {
		blockStart, blockEnd := m[0], m[1]
		inner := strings.TrimSpace(content[m[2]:m[3]])
		parsed := parseInlineToolCallPayload(inner, len(calls))
		if len(parsed) == 0 {
			continue
		}
		rebuilt.WriteString(content[last:blockStart])
		calls = append(calls, parsed...)
		last = blockEnd
	}
	if len(calls) == 0 {
		return content, nil, false
	}
	rebuilt.WriteString(content[last:])
	return strings.TrimSpace(rebuilt.String()), calls, true
}

func extractBareQwen3Functions(content string) ([]compatToolCall, string, bool) {
	matches := reQwen3Function.FindAllStringSubmatchIndex(content, -1)
	if len(matches) == 0 {
		return nil, content, false
	}
	var calls []compatToolCall
	var rebuilt strings.Builder
	last := 0
	for _, m := range matches {
		name := strings.TrimSpace(content[m[2]:m[3]])
		body := content[m[4]:m[5]]
		call, ok := buildQwen3XMLCall(name, body, len(calls))
		if !ok {
			continue
		}
		rebuilt.WriteString(content[last:m[0]])
		calls = append(calls, call)
		last = m[1]
	}
	if len(calls) == 0 {
		return nil, content, false
	}
	rebuilt.WriteString(content[last:])
	return calls, strings.TrimSpace(rebuilt.String()), true
}

func parseInlineToolCallPayload(inner string, startIdx int) []compatToolCall {
	if inner == "" {
		return nil
	}
	// 1. Try Qwen3 XML: <function=name><parameter=k>v</parameter></function>
	if fnMatches := reQwen3Function.FindAllStringSubmatch(inner, -1); len(fnMatches) > 0 {
		var out []compatToolCall
		for _, fm := range fnMatches {
			if call, ok := buildQwen3XMLCall(strings.TrimSpace(fm[1]), fm[2], startIdx+len(out)); ok {
				out = append(out, call)
			}
		}
		if len(out) > 0 {
			return out
		}
	}

	// 2. Try Jinja / Hermes JSON-in-XML: {"name": "...", "arguments": {...}}
	cleaned := stripMarkdownCodeFence(inner)
	cleaned = reTrailingComma.ReplaceAllString(strings.TrimSpace(cleaned), "$1")
	if call, ok := parseJinjaJSONToolCall(cleaned, startIdx); ok {
		return []compatToolCall{call}
	}
	// Also tolerate a JSON array of tool calls inside one <tool_call> block.
	if strings.HasPrefix(cleaned, "[") {
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(cleaned), &arr); err == nil {
			var out []compatToolCall
			for _, elem := range arr {
				if call, ok := parseJinjaJSONToolCall(string(elem), startIdx+len(out)); ok {
					out = append(out, call)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

func buildQwen3XMLCall(name, body string, idx int) (compatToolCall, bool) {
	if name == "" {
		return compatToolCall{}, false
	}
	params := map[string]any{}
	for _, pm := range reQwen3Param.FindAllStringSubmatch(body, -1) {
		key := strings.TrimSpace(pm[1])
		if key == "" {
			continue
		}
		val := strings.TrimPrefix(pm[2], "\n")
		val = strings.TrimSuffix(val, "\n")
		params[key] = decodeQwen3ParamValue(val)
	}
	argsBytes, err := json.Marshal(params)
	if err != nil {
		return compatToolCall{}, false
	}
	return compatToolCall{
		ID:   fmt.Sprintf("call_compat_%d", idx),
		Type: "function",
		Function: compatToolFunction{
			Name:      name,
			Arguments: string(argsBytes),
		},
	}, true
}

func decodeQwen3ParamValue(raw string) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Parse structured JSON values (objects, arrays, booleans, null, or clean
	// numbers without leading zeros like "0123") while keeping plain strings intact.
	switch trimmed[0] {
	case '{', '[':
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
			return v
		}
	case 't', 'f', 'n':
		if trimmed == "true" || trimmed == "false" || trimmed == "null" {
			var v any
			if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
				return v
			}
		}
	default:
		if (trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')) &&
			!(len(trimmed) > 1 && trimmed[0] == '0' && trimmed[1] >= '0' && trimmed[1] <= '9') {
			var n json.Number
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&n); err == nil && !dec.More() {
				if i, err := n.Int64(); err == nil {
					return i
				}
				if f, err := n.Float64(); err == nil {
					return f
				}
			}
		}
	}
	return raw
}

func parseJinjaJSONToolCall(raw string, idx int) (compatToolCall, bool) {
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return compatToolCall{}, false
	}
	var obj struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		Arguments  json.RawMessage `json:"arguments"`
		Parameters json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return compatToolCall{}, false
	}
	name := strings.TrimSpace(obj.Name)
	if name == "" {
		return compatToolCall{}, false
	}
	argsRaw := obj.Arguments
	if len(bytes.TrimSpace(argsRaw)) == 0 {
		argsRaw = obj.Parameters
	}
	argsStr := "{}"
	at := bytes.TrimSpace(argsRaw)
	if len(at) > 0 && !bytes.Equal(at, []byte("null")) {
		if at[0] == '"' {
			var s string
			if err := json.Unmarshal(at, &s); err == nil {
				if repaired, ok := repairToolCallArgumentsJSON(s); ok {
					argsStr = repaired
				} else {
					argsStr = s
				}
			}
		} else {
			var compact bytes.Buffer
			if err := json.Compact(&compact, at); err == nil {
				argsStr = compact.String()
			}
		}
	}
	id := strings.TrimSpace(obj.ID)
	if id == "" {
		id = fmt.Sprintf("call_compat_%d", idx)
	}
	return compatToolCall{
		ID:   id,
		Type: "function",
		Function: compatToolFunction{
			Name:      name,
			Arguments: argsStr,
		},
	}, true
}
