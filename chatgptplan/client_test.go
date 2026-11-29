package chatgptplan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInterleavedCallsAndReplayItems(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if string(body["store"]) != "false" || string(body["stream"]) != "true" {
			t.Errorf("flags: %s %s", body["store"], body["stream"])
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing authorization")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range []string{
			`{"type":"response.output_item.added","output_index":0,"item":{"id":"a","type":"function_call"}}`,
			`{"type":"response.output_item.added","output_index":1,"item":{"id":"b","type":"function_call"}}`,
			`{"type":"response.function_call_arguments.delta","output_index":0,"item_id":"a","delta":"a"}`,
			`{"type":"response.function_call_arguments.delta","output_index":1,"item_id":"b","delta":"b"}`,
			`{"type":"response.completed","response":{"status":"completed","output":[{"type":"reasoning","id":"r","encrypted_content":"opaque"},{"type":"function_call","id":"a","namespace":"local","name":"read","arguments":"{}","call_id":"c1"},{"type":"function_call","id":"b","namespace":"local","name":"read","arguments":"{}","call_id":"c2"}]}}`,
		} {
			fmt.Fprintf(w, "data: %s\n\n", e)
		}
	}))
	defer srv.Close()
	req := json.RawMessage(`{"model":"test","input":[{"role":"user","content":"hello"}],"stream":false,"store":true,"tools":[{"type":"namespace","name":"local","description":"Local tools","tools":[{"type":"function","name":"read","parameters":{"type":"object"}}]}]}`)
	var got []string
	result, err := (Client{HTTPClient: srv.Client(), Endpoint: srv.URL}).Stream(context.Background(), "test-token", req, func(e Event) {
		if strings.Contains(e.Type, "arguments.delta") {
			got = append(got, fmt.Sprintf("%d:%s", *e.OutputIndex, e.ItemID))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "0:a,1:b" {
		t.Fatalf("correlation %v", got)
	}
	if len(result.Output) != 3 || !strings.Contains(string(result.Output[0]), `"encrypted_content":"opaque"`) || !strings.Contains(string(result.Output[1]), `"namespace":"local"`) {
		t.Fatalf("output %s", result.Response)
	}
}
func TestTerminalFailures(t *testing.T) {
	for _, tc := range []struct{ name, wire, kind, code string }{
		{"eof", "data: {\"type\":\"response.created\"}\n\n", "interrupted", ""},
		{"truncated terminal", "data: {\"type\":\"response.completed\"}", "interrupted", ""},
		{"failed", "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"rate_limit_exceeded\"}}}\n\n", "response.failed", "rate_limit_exceeded"},
		{"incomplete", "data: {\"type\":\"response.incomplete\",\"response\":{\"incomplete_details\":{\"reason\":\"content_filter\"}}}\n\n", "response.incomplete", "content_filter"},
		{"wrong correlation", "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"item_id\":\"unknown\"}\n\n", "invalid_event", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := consume(strings.NewReader(tc.wire), nil)
			var se *StreamError
			if !errors.As(err, &se) || se.Kind != tc.kind || se.Code != tc.code {
				t.Fatalf("error %#v", err)
			}
		})
	}
}
func TestRejectUnsupportedRequests(t *testing.T) {
	for _, s := range []string{`{"input":[],"temperature":0}`, `{"input":[],"previous_response_id":"x"}`, `{"input":[{"role":"system","content":"x"}]}`, `{"input":[],"tools":[{"type":"function","name":"x"}]}`, `{"input":[],"tools":[{"type":"file_search"}]}`, `{"input":"hello"}`, `{"input":[],"tools":[{"type":"namespace","name":"n","description":"d","tools":[{"type":"tool_search","name":"x"}]}]}`} {
		if _, err := prepare([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCredentialsAndTimeout(t *testing.T) {
	var reached bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	original := source.Client()
	c := Client{HTTPClient: original, Endpoint: source.URL}
	_, err := c.Stream(context.Background(), "test-token", json.RawMessage(`{"input":[]}`), nil)
	var se *StreamError
	if !errors.As(err, &se) || se.Kind != "http" || se.HTTPStatus != 307 || reached {
		t.Fatalf("redirect: %v reached=%v", err, reached)
	}
	if original.CheckRedirect != nil || original.Timeout != 0 {
		t.Fatal("mutated supplied client")
	}
	_, err = c.Stream(context.Background(), " \t", json.RawMessage(`{"input":[]}`), nil)
	if !errors.As(err, &se) || se.Kind != "empty_token" {
		t.Fatalf("empty token: %v", err)
	}
	secret := "transport-secret"
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("missing default timeout")
		}
		return nil, fmt.Errorf("request contained %s", secret)
	})
	_, err = (Client{HTTPClient: &http.Client{Transport: transport}, Endpoint: "https://example.invalid"}).Stream(context.Background(), "token", json.RawMessage(`{"input":[]}`), nil)
	if !errors.As(err, &se) || se.Kind != "transport" || errors.Unwrap(err) != nil || strings.Contains(fmt.Sprintf("%+v", err), secret) {
		t.Fatalf("transport error leaked: %v", err)
	}
}
