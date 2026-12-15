package traffic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// A global HTTPS proxy must pass certificate validation before receiving its
// Basic credentials. Check pinned dials and ordinary recording traffic.
func TestHTTPSGlobalProxyCertificate(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		name := "untrusted"
		if trusted {
			name = "trusted"
		}
		t.Run(name, func(t *testing.T) {
			var credentials atomic.Int32
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Proxy-Authorization") == "Basic dGVzdC11c2VyOnRlc3QtcGFzc3dvcmQ=" {
					credentials.Add(1)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer proxy.Close()
			u, _ := url.Parse(proxy.URL)
			u.User = url.UserPassword("test-user", "test-password")
			tr, _, proxyURL := startProxy(t)
			if trusted {
				tr.upstreamTLSRoots = proxy.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			}
			if err := tr.SetUpstreamProxy(u.String()); err != nil {
				t.Fatal(err)
			}
			conn, err := tr.openUpstream(context.Background(), "tcp", "target.invalid:443")
			if trusted && err != nil {
				t.Fatalf("trusted HTTPS proxy refused pinned dial: %v", err)
			}
			if !trusted && err == nil {
				conn.Close()
				t.Fatal("untrusted HTTPS proxy accepted pinned dial")
			}
			if conn != nil {
				conn.Close()
			}
			if resp, err := proxyClient(t, tr, proxyURL).Get("http://target.invalid/"); err == nil {
				resp.Body.Close()
			}
			if got := credentials.Load(); trusted && got < 2 {
				t.Fatalf("trusted HTTPS proxy received %d authenticated CONNECT requests, want at least 2", got)
			} else if !trusted && got != 0 {
				t.Fatalf("untrusted HTTPS proxy received %d credential-bearing requests", got)
			}
		})
	}
}
