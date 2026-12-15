package fingerprint

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestUpstreamTLSHook runs a full request over a connection whose upstream TLS
// handshake went through the go-mitmproxy hook (SetUpstreamTLSDialer), proving
// the recording proxy re-originates with a browser profile instead of the Go
// standard library's fixed ClientHello.
func TestUpstreamTLSHook(t *testing.T) {
	orig := Logf
	defer func() { Logf = orig }()
	cap := &capturedLogger{}
	Logf = cap.Printf

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream-ok"))
	}))
	defer srv.Close()

	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := UpstreamTLS()(context.Background(), raw, &tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	if !cs.HandshakeComplete {
		t.Error("handshake not complete")
	}
	if cs.Version == 0 {
		t.Error("no TLS version negotiated")
	}

	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "upstream-ok" {
		t.Errorf("body = %q, want %q", b, "upstream-ok")
	}

	// The hook must log which profile shaped the ClientHello.
	found := false
	for _, l := range cap.snapshot() {
		if strings.Contains(l, "upstream TLS via") {
			found = true
		}
	}
	if !found {
		t.Error("expected the hook to log the profile it used")
	}
}

// TestUpstreamTLSHookNilClientHello checks the defensive path: the proxy always
// has a ClientHello by handshake time, but the hook must not panic on a nil one.
func TestUpstreamTLSHookNilClientHello(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := UpstreamTLS()(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !conn.ConnectionState().HandshakeComplete {
		t.Error("handshake not complete")
	}
}
