package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// chatgptSubscriptionTransport enforces the public Responses API contract
// for a ChatGPT plan grant. The OAuth credential is fetched for each request,
// so a cached provider survives token refresh without caching a bearer value.
type chatgptSubscriptionTransport struct {
	base   http.RoundTripper
	source ChatGPTTokenSource
}

func (t chatgptSubscriptionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "api.openai.com" ||
		req.URL.Path != "/v1/responses" || req.Method != http.MethodPost {
		return nil, errors.New("ChatGPT Subscription requires the public Responses API")
	}
	if req.Body == nil {
		return nil, errors.New("Responses request has no body")
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, (16<<20)+1))
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read Responses request: %w", err)
	}
	if len(body) > 16<<20 {
		return nil, errors.New("Responses request too large")
	}
	var input map[string]json.RawMessage
	if err = json.Unmarshal(body, &input); err != nil || input == nil {
		return nil, errors.New("invalid Responses request body")
	}
	for _, unsupported := range []string{
		"background", "conversation", "max_output_tokens", "max_tool_calls",
		"metadata", "moderation", "multi_agent", "prompt", "prompt_cache_retention",
		"safety_identifier", "temperature", "top_logprobs", "top_p", "truncation",
		"user", "previous_response_id", "tool_search",
	} {
		delete(input, unsupported)
	}
	// The subscription route accepts locally-defined tools through an
	// additional_tools input item. This keeps Norma's unqualified function names
	// intact on its incoming call events and all following tool-result replays.
	if definitions, present := input["tools"]; present {
		var tools []json.RawMessage
		if err := json.Unmarshal(definitions, &tools); err != nil {
			return nil, errors.New("invalid Responses tool definitions")
		}
		delete(input, "tools")
		if len(tools) > 0 {
			var history []json.RawMessage
			if err := json.Unmarshal(input["input"], &history); err != nil {
				return nil, errors.New("invalid Responses input array")
			}
			entry, err := json.Marshal(map[string]any{
				"type": "additional_tools", "role": "developer", "tools": tools,
			})
			if err != nil {
				return nil, err
			}
			history = append([]json.RawMessage{entry}, history...)
			input["input"], err = json.Marshal(history)
			if err != nil {
				return nil, err
			}
		}
	}
	if len(input["input"]) == 0 || input["input"][0] != '[' {
		return nil, errors.New("ChatGPT Subscription requires an input array")
	}
	// Norma already puts its system prompt in the supported instructions
	// field. Reject a future adapter regression instead of sending a prohibited
	// system-role input item.
	var history []map[string]json.RawMessage
	if err := json.Unmarshal(input["input"], &history); err != nil {
		return nil, errors.New("invalid Responses input array")
	}
	for _, item := range history {
		if string(item["role"]) == `"system"` {
			return nil, errors.New("system-role Responses input is unsupported")
		}
	}
	input["store"] = json.RawMessage("false")
	input["stream"] = json.RawMessage("true")
	body, err = json.Marshal(input)
	if err != nil {
		return nil, err
	}
	token, err := t.source.AccessToken(req.Context())
	if err != nil {
		return nil, errors.New("ChatGPT Subscription token unavailable")
	}
	if token == "" {
		return nil, errors.New("ChatGPT Subscription token unavailable")
	}
	out := req.Clone(req.Context())
	out.Header = req.Header.Clone()
	out.Header.Set("Authorization", "Bearer "+token)
	out.Header.Set("Content-Type", "application/json")
	out.Header.Set("Accept", "text/event-stream")
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.GetBody = nil
	return t.base.RoundTrip(out)
}
