package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestWebhookContentTypeOverridesNonCanonicalHeader(t *testing.T) {
	t.Parallel()
	var gotCT, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotCustom = r.Header.Get("X-Custom")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := map[string]any{
		"url":          srv.URL,
		"method":       http.MethodPost,
		"content_type": "application/vnd.artex+json",
		"headers": map[string]any{
			"content-type": "application/json",
			"CONTENT-TYPE": "text/plain",
			"X-Custom":     "kept",
		},
	}
	for i := range 25 {
		gotCT, gotCustom = "", ""
		if _, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
			t.Fatalf("attempt %d: Send failed: %v", i, err)
		}
		if gotCT != "application/vnd.artex+json" {
			t.Fatalf("attempt %d: Content-Type = %q, want %q", i, gotCT, "application/vnd.artex+json")
		}
		if gotCustom != "kept" {
			t.Fatalf("attempt %d: X-Custom = %q, want %q", i, gotCustom, "kept")
		}
	}
}

type webhookRoundTripFunc func(*http.Request) (*http.Response, error)

func (f webhookRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookRejectsSameHostSchemeDowngrade(t *testing.T) {
	var downgradedHit bool
	var sameOriginHit bool
	origHTTP := httpClient.Transport
	origSame := sameOriginClient.Transport
	rt := webhookRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Scheme == "https" && r.URL.Path == "/downgrade":
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"http://hook.example.com/downgrade"}},
				Body:       http.NoBody,
				Request:    r,
			}, nil
		case r.URL.Scheme == "http" && r.URL.Path == "/downgrade":
			downgradedHit = true
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		case r.URL.Scheme == "https" && r.URL.Path == "/slash":
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"https://hook.example.com/slash/"}},
				Body:       http.NoBody,
				Request:    r,
			}, nil
		case r.URL.Scheme == "https" && r.URL.Path == "/slash/":
			sameOriginHit = true
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: r}, nil
		}
	})
	httpClient.Transport = rt
	sameOriginClient.Transport = rt
	t.Cleanup(func() {
		httpClient.Transport = origHTTP
		sameOriginClient.Transport = origSame
	})

	cfg := map[string]any{
		"url":     "https://hook.example.com/downgrade",
		"headers": map[string]any{"Authorization": "Bearer s3cret"},
	}
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("expected different-origin redirect error on HTTPS->HTTP downgrade, got %v", err)
	}
	if downgradedHit {
		t.Fatal("webhook followed HTTPS->HTTP downgrade and resent Authorization header in cleartext")
	}

	okCfg := map[string]any{
		"url":     "https://hook.example.com/slash",
		"headers": map[string]any{"Authorization": "Bearer s3cret"},
	}
	if _, err := (webhookChannel{}).Send(context.Background(), okCfg, singleMsg()); err != nil || !sameOriginHit {
		t.Fatalf("expected same-origin redirect to succeed, hit=%v err=%v", sameOriginHit, err)
	}
}

// An error names the HTTP status and keeps its retry class, without any text
// from the receiver's response body.
func TestWebhookErrorOmitsPeerResponseBody(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-secret-7f3a"
	for _, tc := range []struct {
		status    int
		permanent bool
	}{
		{http.StatusUnauthorized, true},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"detail":"receiver text, `+r.Header.Get("Authorization")+`"}`)
		}))
		cfg := map[string]any{
			"url":     srv.URL,
			"headers": map[string]any{"Authorization": "Bearer " + secret},
		}
		_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d: Send returned no error", tc.status)
		}
		if want := "HTTP " + strconv.Itoa(tc.status); !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "receiver text") {
			t.Errorf("HTTP %d: error carries the response body: %q", tc.status, err)
		}
		if got := IsPermanent(err); got != tc.permanent {
			t.Errorf("HTTP %d: permanent = %v, want %v", tc.status, got, tc.permanent)
		}
	}
}
