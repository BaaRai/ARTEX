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

func TestStructuredHTTPErrors(t *testing.T) {
	for _, tc := range []struct {
		status           int
		code, typ, param string
	}{
		{429, "subscription_sharing_usage_limit_exceeded", "rate_limit_error", "model"},
		{429, "subscription_sharing_usage_unavailable", "rate_limit_error", ""},
		{429, "rate_limit_exceeded", "rate_limit_error", ""},
		{403, "permission_denied", "permission_error", ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("x-request-id", "req_ABC123")
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"error":{"code":%q,"type":%q,"param":%q,"message":"do not expose secret"}}`, tc.code, tc.typ, tc.param)
			}))
			defer srv.Close()
			c := Client{HTTPClient: srv.Client(), Endpoint: srv.URL, ModelsEndpoint: srv.URL}
			for _, call := range []func() error{func() error { _, e := c.ListModels(context.Background(), "test-secret"); return e }, func() error {
				_, e := c.Stream(context.Background(), "test-secret", json.RawMessage(`{"input":[]}`), nil)
				return e
			}} {
				err := call()
				var he *HTTPError
				if !errors.As(err, &he) || he.StatusCode != tc.status || he.Code != tc.code || he.Type != tc.typ || he.Param != tc.param || he.RequestID != "req_ABC123" {
					t.Fatalf("error %#v", err)
				}
				if strings.Contains(fmt.Sprintf("%+v", err), "secret") {
					t.Fatal("leaked message")
				}
			}
		})
	}
}
func TestUntrustedErrorFieldsAndLimit(t *testing.T) {
	for _, payload := range []string{`{"error":{"code":"token-secret","type":"x\nInjected","param":"https://evil","message":"token-secret"}}`, strings.Repeat("x", (64<<10)+1)} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("x-request-id", "req_token-secret")
			w.WriteHeader(429)
			w.Write([]byte(payload))
		}))
		c := Client{HTTPClient: srv.Client(), ModelsEndpoint: srv.URL}
		_, err := c.ListModels(context.Background(), "token-secret")
		srv.Close()
		var he *HTTPError
		if !errors.As(err, &he) || he.Code != "" || he.Type != "" || he.Param != "" || he.RequestID != "" || strings.Contains(fmt.Sprintf("%+v", err), "token-secret") {
			t.Fatalf("unsafe error %#v", err)
		}
	}
}
