package chatgptplan

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// HTTPError is an unsuccessful HTTP response. Its fields are restricted to
// recognized values; empty values mean absent or not recognized. RequestID is
// retained only in a conservative OpenAI request-ID format.
type HTTPError struct {
	StatusCode                   int
	Code, Type, Param, RequestID string
}

func (e *HTTPError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("chatgptplan: HTTP %d (%s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("chatgptplan: HTTP %d", e.StatusCode)
}

// Unwrap retains compatibility with clients classifying HTTP errors by Kind.
func (e *HTTPError) Unwrap() error { return &StreamError{Kind: "http", HTTPStatus: e.StatusCode} }

var knownCodes = map[string]bool{
	"subscription_sharing_usage_limit_exceeded": true, "subscription_sharing_usage_unavailable": true,
	"rate_limit_exceeded": true, "insufficient_quota": true, "invalid_api_key": true, "invalid_request_error": true,
	"authentication_error": true, "permission_denied": true, "access_denied": true, "model_not_found": true,
	"server_error": true, "service_unavailable": true, "context_length_exceeded": true,
}
var knownTypes = map[string]bool{"invalid_request_error": true, "authentication_error": true, "permission_error": true, "rate_limit_error": true, "server_error": true, "api_error": true, "insufficient_quota": true}
var knownParams = map[string]bool{"model": true, "input": true, "tools": true, "stream": true, "store": true, "instructions": true, "reasoning": true, "tool_choice": true, "include": true}
var requestIDPattern = regexp.MustCompile(`^req_[A-Za-z0-9]{1,64}$`)

func safeKnown(value, token string, known map[string]bool) string {
	if value == "" || !known[value] || (token != "" && strings.Contains(value, token)) {
		return ""
	}
	return value
}
func parseHTTPError(resp *http.Response, token string) error {
	result := &HTTPError{StatusCode: resp.StatusCode}
	id := resp.Header.Get("x-request-id")
	if requestIDPattern.MatchString(id) && (token == "" || !strings.Contains(id, token)) {
		result.RequestID = id
	}
	const maxErrorBody = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
	if err != nil || len(raw) > maxErrorBody {
		return result
	}
	var body struct {
		Error struct {
			Code  string `json:"code"`
			Type  string `json:"type"`
			Param string `json:"param"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return result
	}
	result.Code = safeKnown(body.Error.Code, token, knownCodes)
	result.Type = safeKnown(body.Error.Type, token, knownTypes)
	result.Param = safeKnown(body.Error.Param, token, knownParams)
	return result
}
