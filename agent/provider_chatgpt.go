package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// chatgptMaxAggregatedResponseBytes bounds how much of a non-streaming call's
// aggregated SSE stream is buffered in memory, matching the request body cap
// enforced above.
const chatgptMaxAggregatedResponseBytes = 16 << 20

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
	// The plan grant only serves this route as a stream, regardless of what
	// the caller asked for; a caller that wanted a single JSON reply (Norma's
	// non-streaming Complete path) is served by aggregating the stream below.
	wantStream := true
	if raw, present := input["stream"]; present {
		_ = json.Unmarshal(raw, &wantStream)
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
	resp, err := t.base.RoundTrip(out)
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK || wantStream {
		return resp, err
	}
	final, aggErr := aggregateChatGPTResponsesStream(resp.Body)
	_ = resp.Body.Close()
	if aggErr != nil {
		return nil, aggErr
	}
	resp.Body = io.NopCloser(bytes.NewReader(final))
	resp.ContentLength = int64(len(final))
	if resp.Header != nil {
		resp.Header.Set("Content-Type", "application/json")
		resp.Header.Del("Content-Encoding")
		resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(final)))
	}
	return resp, nil
}

// aggregateChatGPTResponsesStream collects a Responses API SSE stream into the
// single JSON object a non-streaming call expects: the "response" payload of
// its terminal event (response.completed, or response.failed/incomplete if the
// stream never completed). Non-data lines and events without a usable
// "response" field are ignored; bounded to chatgptMaxAggregatedResponseBytes.
func aggregateChatGPTResponsesStream(body io.Reader) ([]byte, error) {
	scanner := bufio.NewScanner(io.LimitReader(body, chatgptMaxAggregatedResponseBytes+1))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	var dataLines []string
	var final json.RawMessage
	var sawCompleted bool
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = nil
		if payload == "" || payload == "[DONE]" {
			return
		}
		var event struct {
			Type     string          `json:"type"`
			Response json.RawMessage `json:"response"`
		}
		if err := json.Unmarshal([]byte(payload), &event); err != nil || len(event.Response) == 0 {
			return
		}
		switch event.Type {
		case "response.completed":
			final, sawCompleted = event.Response, true
		case "response.failed", "response.incomplete":
			if !sawCompleted {
				final = event.Response
			}
		}
	}
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimPrefix(value, " "))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read ChatGPT Subscription stream: %w", err)
	}
	flush()
	if final == nil {
		return nil, errors.New("ChatGPT Subscription stream had no response event")
	}
	return final, nil
}
