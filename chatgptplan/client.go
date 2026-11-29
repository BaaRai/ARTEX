// Package chatgptplan provides the ChatGPT-plan Responses HTTP streaming wire
// protocol. It does not manage OAuth, model selection, conversation history,
// tool execution, or implement norma's provider interface.
package chatgptplan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client uses HTTPClient for requests. Endpoint must be the public Responses
// URL in production; alternate URLs are useful for offline tests.
type Client struct {
	HTTPClient     *http.Client
	Endpoint       string
	ModelsEndpoint string // defaults to https://api.openai.com/v1/models
}

// StreamError classifies failures without embedding server bodies or tokens.
type StreamError struct {
	Kind       string
	Code       string
	HTTPStatus int
	Cause      error
}

func (e *StreamError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("chatgptplan: %s (HTTP %d)", e.Kind, e.HTTPStatus)
	}
	if e.Code != "" {
		return fmt.Sprintf("chatgptplan: %s (%s)", e.Kind, e.Code)
	}
	return "chatgptplan: " + e.Kind
}
func (e *StreamError) Unwrap() error { return e.Cause }

// Event carries the untouched event JSON and its correlation identifiers.
// The callback must copy Data if it needs to retain or modify it independently.
type Event struct {
	Type        string
	OutputIndex *int
	ItemID      string
	Data        json.RawMessage
}

// Result preserves the full terminal response and each complete output item.
// Preserve Output in order and replay it with tool outputs as appropriate.
type Result struct {
	Response json.RawMessage
	Output   []json.RawMessage
}

var forbidden = map[string]bool{"background": true, "conversation": true, "max_output_tokens": true, "max_tool_calls": true, "metadata": true, "moderation": true, "multi_agent": true, "prompt": true, "prompt_cache_retention": true, "safety_identifier": true, "temperature": true, "top_logprobs": true, "top_p": true, "truncation": true, "user": true, "previous_response_id": true}

// Stream validates a complete stateless Responses request and consumes its SSE
// stream. token is used only as a Bearer header. The caller owns history and
// must retain returned reasoning items and function calls when continuing.
func (c Client) Stream(ctx context.Context, token string, request json.RawMessage, onEvent func(Event)) (*Result, error) {
	if strings.TrimSpace(token) == "" {
		return nil, &StreamError{Kind: "empty_token"}
	}
	body, err := prepare(request)
	if err != nil {
		return nil, err
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://api.openai.com/v1/responses"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, &StreamError{Kind: "request"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	client := c.safeHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		// Transport errors may contain request details or secrets. Do not expose
		// their message or an unwrap path to the caller.
		return nil, &StreamError{Kind: "transport"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseHTTPError(resp, token)
	}
	return consume(resp.Body, onEvent)
}

func (c Client) safeHTTPClient() *http.Client {
	base := c.HTTPClient
	if base == nil {
		base = http.DefaultClient
	}
	// Copy, rather than mutate, a caller-owned client. Never forward credentials
	// on redirects, even if the supplied client permits them.
	client := *base
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Timeout <= 0 {
		client.Timeout = 10 * time.Minute
	}
	return &client
}
func prepare(raw []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, errors.New("chatgptplan: request must be a JSON object")
	}
	for k := range obj {
		if forbidden[k] {
			return nil, fmt.Errorf("chatgptplan: unsupported request field %s", k)
		}
	}
	var input []json.RawMessage
	if err := json.Unmarshal(obj["input"], &input); err != nil || input == nil {
		return nil, errors.New("chatgptplan: input must be an array")
	}
	for _, rawItem := range input {
		if err := rejectUnsupportedInput(rawItem); err != nil {
			return nil, err
		}
		var item struct {
			Role string `json:"role"`
			Type string `json:"type"`
		}
		if json.Unmarshal(rawItem, &item) != nil {
			return nil, errors.New("chatgptplan: invalid input item")
		}
		if item.Role == "system" {
			return nil, errors.New("chatgptplan: system input is unsupported; use developer or instructions")
		}
		if item.Type == "additional_tools" {
			return nil, errors.New("chatgptplan: additional_tools input is not supported by this client")
		}
	}
	if rawTools, ok := obj["tools"]; ok {
		var tools []struct {
			Type        string `json:"type"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Tools       []struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"tools"`
		}
		if json.Unmarshal(rawTools, &tools) != nil || tools == nil {
			return nil, errors.New("chatgptplan: tools must be an array")
		}
		for _, t := range tools {
			switch t.Type {
			case "namespace":
				if t.Name == "" || t.Description == "" || len(t.Tools) == 0 {
					return nil, errors.New("chatgptplan: invalid namespace")
				}
				for _, f := range t.Tools {
					if (f.Type != "function" && f.Type != "custom") || f.Name == "" {
						return nil, errors.New("chatgptplan: invalid namespace tool")
					}
				}
			case "web_search", "web_search_preview":
			default:
				return nil, fmt.Errorf("chatgptplan: unsupported tool type %q", t.Type)
			}
		}
	}
	obj["store"] = json.RawMessage("false")
	obj["stream"] = json.RawMessage("true")
	return json.Marshal(obj)
}

// Reject input variants the preview cannot process, including nested content.
func rejectUnsupportedInput(raw json.RawMessage) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return errors.New("chatgptplan: invalid input item")
	}
	var walk func(any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case map[string]any:
			if typ, ok := x["type"].(string); ok {
				if strings.Contains(typ, "audio") || strings.Contains(typ, "video") || typ == "tool_search_call" || typ == "tool_search_output" {
					return fmt.Errorf("chatgptplan: unsupported input type %q", typ)
				}
			}
			for _, child := range x {
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range x {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(value)
}

func consume(r io.Reader, cb func(Event)) (*Result, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 16<<20)
	var name string
	var lines []string
	byIndex := map[int]string{}
	dispatch := func() (*Result, error) {
		if len(lines) == 0 {
			name = ""
			return nil, nil
		}
		data := []byte(strings.Join(lines, "\n"))
		lines = nil
		var v struct {
			Type        string `json:"type"`
			OutputIndex *int   `json:"output_index"`
			ItemID      string `json:"item_id"`
			Item        struct {
				ID string `json:"id"`
			} `json:"item"`
			Response json.RawMessage `json:"response"`
			Error    struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, &StreamError{Kind: "invalid_event", Cause: err}
		}
		kind := name
		name = ""
		if kind == "" {
			kind = v.Type
		}
		if kind == "" {
			return nil, &StreamError{Kind: "invalid_event"}
		}
		if kind == "response.output_item.added" {
			if v.OutputIndex == nil || v.Item.ID == "" {
				return nil, &StreamError{Kind: "invalid_event"}
			}
			if old, ok := byIndex[*v.OutputIndex]; ok && old != v.Item.ID {
				return nil, &StreamError{Kind: "invalid_event"}
			}
			byIndex[*v.OutputIndex] = v.Item.ID
		}
		if strings.HasPrefix(kind, "response.function_call_arguments.") {
			if v.OutputIndex == nil || v.ItemID == "" || byIndex[*v.OutputIndex] != v.ItemID {
				return nil, &StreamError{Kind: "invalid_event"}
			}
		}
		if cb != nil {
			cb(Event{Type: kind, OutputIndex: v.OutputIndex, ItemID: v.ItemID, Data: append(json.RawMessage(nil), data...)})
		}
		switch kind {
		case "response.failed", "response.incomplete", "error":
			var info struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
				IncompleteDetails struct {
					Reason string `json:"reason"`
				} `json:"incomplete_details"`
			}
			_ = json.Unmarshal(v.Response, &info)
			code := info.Error.Code
			if code == "" {
				code = info.IncompleteDetails.Reason
			}
			if code == "" {
				code = v.Error.Code
			}
			if !knownCodes[code] && code != "max_output_tokens" && code != "content_filter" {
				code = ""
			}
			return nil, &StreamError{Kind: kind, Code: code}
		case "response.completed":
			var terminal struct {
				Status string            `json:"status"`
				Output []json.RawMessage `json:"output"`
			}
			if json.Unmarshal(v.Response, &terminal) != nil || terminal.Status != "completed" || terminal.Output == nil {
				return nil, &StreamError{Kind: "invalid_terminal"}
			}
			return &Result{Response: append(json.RawMessage(nil), v.Response...), Output: terminal.Output}, nil
		}
		return nil, nil
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			result, err := dispatch()
			if err != nil || result != nil {
				return result, err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			value = ""
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			name = value
		case "data":
			lines = append(lines, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, &StreamError{Kind: "interrupted"}
	}
	// SSE events require a blank-line terminator; an unterminated last event is interrupted.
	return nil, &StreamError{Kind: "interrupted", Cause: io.ErrUnexpectedEOF}
}
