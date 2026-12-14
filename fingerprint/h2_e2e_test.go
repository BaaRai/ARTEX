package fingerprint

import (
	"net/http"
	"testing"
	"time"
)

// TestTransportNegotiatesH2 hits real hosts that support HTTP/2 and asserts the
// transport comes back on HTTP/2 once ForceAttemptHTTP2 + the uTLS ALPN set are
// in place. It is a live-network check: with no egress it simply passes.
func TestTransportNegotiatesH2(t *testing.T) {
	client := &http.Client{Transport: Transport(Direct(), nil, false), Timeout: 15 * time.Second}
	candidates := []string{"https://www.google.com", "https://nghttp2.org", "https://http2.pro"}
	var tried int
	for _, u := range candidates {
		resp, err := client.Get(u)
		if err != nil {
			t.Logf("%s: %v", u, err)
			continue
		}
		tried++
		t.Logf("%s -> %s", u, resp.Proto)
		resp.Body.Close()
		if resp.Proto == "HTTP/2.0" {
			return
		}
	}
	if tried == 0 {
		t.Skip("no egress to any h2 candidate")
	}
	t.Errorf("none of the candidates came back on HTTP/2")
}
