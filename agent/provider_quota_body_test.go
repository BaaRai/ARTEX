package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// An oversized 429 body is classified from a capped prefix, and the caller
// still receives the body byte-for-byte.
func TestQuotaAwareTransportCapsClassificationRead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
	}{
		{"quota", `{"code":"insufficient_quota"}` + strings.Repeat("x", 256<<10), http.StatusPaymentRequired},
		{"rate limit", `{"message":"rate limit exceeded"}` + strings.Repeat("x", 256<<10), http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Status:     http.StatusText(http.StatusTooManyRequests),
					Body:       io.NopCloser(strings.NewReader(tc.body)),
					Header:     make(http.Header),
				}, nil
			})}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.invalid", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.body {
				t.Fatalf("body round-trip changed it: got %d bytes, want %d", len(got), len(tc.body))
			}
		})
	}
}
