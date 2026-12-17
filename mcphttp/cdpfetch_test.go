package mcphttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestChromiumRTBufferedFetch drives a GET through the CDP round tripper against
// a local server and checks Chromium itself issued it (real Chrome UA) and the
// response round-trips intact.
func TestChromiumRTBufferedFetch(t *testing.T) {
	var gotUA, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// jsFetch navigates the tab to the origin (GET /) and Chromium also fetches
		// /favicon.ico; only the real /probe fetch carries our headers.
		if r.URL.Path == "/probe" {
			gotUA = r.Header.Get("User-Agent")
			gotCustom = r.Header.Get("X-Custom")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"n":42}`))
	}))
	defer srv.Close()

	rt := newChromiumRT(func() string { return "" }, false, nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/probe", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Custom", "abc123")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if string(body) != `{"ok":true,"n":42}` {
		t.Fatalf("body = %q", body)
	}
	if gotCustom != "abc123" {
		t.Fatalf("custom header not forwarded: %q", gotCustom)
	}
	t.Logf("server saw UA: %q", gotUA)
	if !strings.Contains(gotUA, "Chrome/156") {
		t.Errorf("UA is not real Chrome (HeadlessChrome tell?): %q", gotUA)
	}
}

// TestChromiumRTPostBody verifies a POST with a body + custom header is rewritten
// onto the navigation by the Fetch domain and reaches the origin intact.
func TestChromiumRTPostBody(t *testing.T) {
	var gotMethod, gotBody, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// jsFetch navigates the tab to the origin (GET /) and Chromium also fetches
		// /favicon.ico; only the real /rpc fetch carries our POST + body.
		if r.URL.Path == "/rpc" {
			gotMethod = r.Method
			gotCT = r.Header.Get("Content-Type")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"echo":` + gotBody + `}`))
	}))
	defer srv.Close()

	rt := newChromiumRT(func() string { return "" }, false, nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/rpc", strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if !strings.Contains(gotBody, `"initialize"`) {
		t.Fatalf("body not forwarded: %q", gotBody)
	}
	if gotCT != "application/json" {
		t.Fatalf("content-type = %q", gotCT)
	}
	if !bytes.Contains(body, []byte(`"initialize"`)) {
		t.Fatalf("response body = %q", body)
	}
	t.Logf("POST ok, server saw method=%s ct=%s", gotMethod, gotCT)
}
