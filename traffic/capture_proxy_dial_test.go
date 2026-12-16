package traffic

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/url"
	"testing"
)

func TestHTTPProxyDialerConnectsToPinnedAddress(t *testing.T) {
	proxyURL, err := url.Parse("http://proxy.example:3128")
	if err != nil {
		t.Fatal(err)
	}
	want := "203.0.113.7:80"
	seen := make(chan string, 1)
	connect := func(context.Context, string, string) (net.Conn, error) {
		client, proxy := net.Pipe()
		go func() {
			defer proxy.Close()
			req, err := http.ReadRequest(bufio.NewReader(proxy))
			if err != nil {
				seen <- "read error: " + err.Error()
				return
			}
			seen <- req.Host
			_, _ = proxy.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		}()
		return client, nil
	}

	conn, err := dialHTTPUpstreamProxy(t.Context(), proxyURL, want, connect)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := <-seen; got != want {
		t.Fatalf("HTTP proxy CONNECT target = %q, want pinned address %q", got, want)
	}
}
