package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Unsupported fields on the Sign in with ChatGPT open-source Responses route.
// See https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations
var siwcUnsupportedResponsesFields = []string{
	"background",
	"conversation",
	"max_output_tokens",
	"max_tool_calls",
	"metadata",
	"moderation",
	"multi_agent",
	"prompt",
	"prompt_cache_retention",
	"safety_identifier",
	"temperature",
	"top_logprobs",
	"top_p",
	"truncation",
	"user",
	"previous_response_id",
}

// siwcResponsesTransport rewrites Responses requests into the contract accepted
// by the ChatGPT plan usage route:
//   - store=false, stream=true;
//   - unsupported fields omitted;
//   - top-level function tools moved into the first additional_tools input item;
//   - explicit system-role input items converted to developer messages.
type siwcResponsesTransport struct {
	base http.RoundTripper
}

func (t siwcResponsesTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := strings.TrimRight(req.URL.Path, "/")
	if req.Method != http.MethodPost || !strings.HasSuffix(path, "/responses") {
		return t.base.RoundTrip(req)
	}
	raw, err := readSIWCRequestBytes(req)
	if err != nil {
		return nil, err
	}
	rewritten, err := rewriteSIWCResponsesBody(raw)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(rewritten))
	out.ContentLength = int64(len(rewritten))
	out.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(rewritten)), nil
	}
	out.Header = req.Header.Clone()
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	out.Header.Del("Content-Length")
	return t.base.RoundTrip(out)
}

func readSIWCRequestBytes(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err == nil {
			defer rc.Close()
			b, readErr := io.ReadAll(rc)
			if readErr == nil {
				return b, nil
			}
		}
	}
	b, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read ChatGPT request body: %w", err)
	}
	return b, nil
}

func rewriteSIWCResponsesBody(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("ChatGPT Responses request body is empty")
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return nil, errors.New("ChatGPT Responses request is not a JSON object")
	}
	for _, field := range siwcUnsupportedResponsesFields {
		delete(body, field)
	}
	body["store"] = json.RawMessage("false")
	body["stream"] = json.RawMessage("true")

	// Normalize input to an array. A string input is the Responses shorthand for
	// one user message.
	var input []json.RawMessage
	if rawInput, ok := body["input"]; ok && len(bytes.TrimSpace(rawInput)) > 0 && string(bytes.TrimSpace(rawInput)) != "null" {
		var s string
		if json.Unmarshal(rawInput, &s) == nil {
			item, err := json.Marshal(map[string]any{"role": "user", "content": s})
			if err != nil {
				return nil, err
			}
			input = []json.RawMessage{item}
		} else if err := json.Unmarshal(rawInput, &input); err != nil {
			return nil, errors.New("ChatGPT Responses input must be a string or an array")
		}
	}

	// Convert explicit system-role input items to developer messages, which the
	// SIWC route accepts (system input items are rejected).
	for i, item := range input {
		var fields map[string]json.RawMessage
		if json.Unmarshal(item, &fields) != nil {
			continue
		}
		var role string
		if rawRole, ok := fields["role"]; ok && json.Unmarshal(rawRole, &role) == nil && role == "system" {
			fields["role"] = json.RawMessage(`"developer"`)
			encoded, err := json.Marshal(fields)
			if err != nil {
				return nil, err
			}
			input[i] = encoded
		}
	}

	// The SIWC route accepts function/custom tools through additional_tools
	// input items (or namespaces), not as raw top-level function tools.
	if rawTools, ok := body["tools"]; ok {
		var tools []json.RawMessage
		trimmed := bytes.TrimSpace(rawTools)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			if err := json.Unmarshal(rawTools, &tools); err != nil {
				return nil, errors.New("ChatGPT Responses tools must be an array")
			}
		}
		delete(body, "tools")
		if len(tools) > 0 {
			additional, err := json.Marshal(struct {
				Type  string            `json:"type"`
				Role  string            `json:"role"`
				Tools []json.RawMessage `json:"tools"`
			}{Type: "additional_tools", Role: "developer", Tools: tools})
			if err != nil {
				return nil, err
			}
			input = append([]json.RawMessage{additional}, input...)
		}
	}
	if input == nil {
		input = []json.RawMessage{}
	}
	encodedInput, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	body["input"] = encodedInput
	return json.Marshal(body)
}
