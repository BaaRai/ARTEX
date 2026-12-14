package fingerprint

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// mustRequest builds a GET request for url, failing the test on error.
func mustRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// TestTransportTLSHandshake runs a full request over a connection whose TLS
// handshake went through uTLS, proving the DialTLSContext path completes a real
// handshake against a real server.
func TestTransportTLSHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tls-ok"))
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	tr := Transport(Direct(), pool, false)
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
	if string(b) != "tls-ok" {
		t.Errorf("body = %q, want %q", b, "tls-ok")
	}
}

// TestTransportInsecureSkipsVerification checks that insecure=true lets a
// request through to a server whose certificate is not in any trusted pool.
func TestTransportInsecureSkipsVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("insecure-ok"))
	}))
	defer srv.Close()

	tr := Transport(Direct(), nil, true)
	defer tr.CloseIdleConnections()

	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "insecure-ok" {
		t.Errorf("body = %q, want %q", b, "insecure-ok")
	}
}

// capturedLogger collects the lines Logf emits during a test.
type capturedLogger struct {
	mu    sync.Mutex
	lines []string
}

func (c *capturedLogger) Printf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

func (c *capturedLogger) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.lines))
	copy(out, c.lines)
	return out
}

// TestRoundTripLogsProfile verifies RoundTrip records the chosen profile.
func TestRoundTripLogsProfile(t *testing.T) {
	orig := Logf
	defer func() { Logf = orig }()
	cap := &capturedLogger{}
	Logf = cap.Printf

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tr := RoundTripper(nil, nil, false)
	if _, err := tr.RoundTrip(mustRequest(t, srv.URL)); err != nil {
		t.Fatal(err)
	}

	lines := cap.snapshot()
	if len(lines) == 0 {
		t.Fatal("expected RoundTrip to log the profile")
	}
	found := false
	for _, l := range lines {
		if strings.Contains(l, "uses profile") {
			found = true
		}
	}
	if !found {
		t.Errorf("no log line mentioned the profile; got %v", lines)
	}
}

// TestAllProfilesHandshake pins the rotation so nextBrowser() returns exactly
// one profile per subtest, then runs a real TLS handshake for each. It catches a
// profile whose ClientHello the server (or the local TLS stack) rejects, which a
// single rotated handshake would otherwise hide.
func TestAllProfilesHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	for i, b := range browsers {
		i, b := i, b
		t.Run(b.name, func(t *testing.T) {
			// Pin the rotation index so the request uses profile i.
			rotateMu.Lock()
			rotateIdx = i
			rotateMu.Unlock()

			tr := Transport(Direct(), pool, false)
			defer tr.CloseIdleConnections()

			resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
		})
	}
}
