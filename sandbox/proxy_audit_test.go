package sandbox

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/accessaudit"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func auditTestProxy(t *testing.T) (*EgressProxy, *http.Client, string) {
	t.Helper()
	ca, err := OpenTaskAuditCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewEgressPolicy("task-a", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(policy)
	p.CA = ca
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	pu, _ := url.Parse(srv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(tr.CloseIdleConnections)
	return p, &http.Client{Transport: tr}, srv.URL
}

func TestDockerAuditHTTPSRedirectScopeAndUpstreamTrust(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credential reached target")
		}
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final?secret=hidden", 302)
			return
		}
		w.WriteHeader(204)
	}))
	defer target.Close()
	p, client, _ := auditTestProxy(t)
	var mu sync.Mutex
	var events []string
	p.Audit = func(e accessaudit.Event) {
		u, _, _ := accessaudit.RedactURL(e.URL)
		mu.Lock()
		events = append(events, fmt.Sprintf("%s %s %d %s", e.RequestID, e.Outcome, e.Status, u))
		mu.Unlock()
	}
	// MITM trust on the worker does not disable origin certificate verification.
	res, err := client.Get(target.URL + "/untrusted")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 502 || hits.Load() != 0 {
		t.Fatalf("untrusted origin accepted: %d hits=%d", res.StatusCode, hits.Load())
	}
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	p.UpstreamTLS = &tls.Config{RootCAs: roots}
	req, _ := http.NewRequest("GET", target.URL+"/start", nil)
	req.Header.Set("Proxy-Authorization", "secret-proxy-header")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatal(res.Status)
	}
	res, err = client.Get("http://169.254.169.254/latest/meta-data")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal(res.Status)
	}
	mu.Lock()
	defer mu.Unlock()
	text := strings.Join(events, "\n")
	if strings.Contains(text, "hidden") || !strings.Contains(text, "response_headers 302 "+target.URL+"/start") || !strings.Contains(text, "response_headers 204 "+target.URL+"/final") || !strings.Contains(text, "transport_error 0 "+target.URL+"/untrusted") {
		t.Fatal(text)
	}
	counts := map[string]int{}
	for _, event := range events {
		counts[strings.Fields(event)[0]]++
	}
	for id, count := range counts {
		if count != 2 {
			t.Fatalf("request/response correlation %s: %d", id, count)
		}
	}
}

func TestDockerAuditTunnelAuthorityCannotPivot(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	p, _, proxyURL := auditTestProxy(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(proxyURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprint(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.CA.cert)
	secure := tls.Client(&bufferedAuditConn{Conn: conn, reader: reader}, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
	defer secure.Close()
	_, err = fmt.Fprintf(secure, "GET %s/stolen HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.URL, strings.TrimPrefix(target.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(bufio.NewReader(secure), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || hits.Load() != 0 {
		t.Fatalf("tunnel pivot: %d hits=%d", resp.StatusCode, hits.Load())
	}
}

func TestTaskAuditCAIsolationAndPersistence(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	first, err := OpenTaskAuditCA(a)
	if err != nil {
		t.Fatal(err)
	}
	again, err := OpenTaskAuditCA(a)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenTaskAuditCA(b)
	if err != nil {
		t.Fatal(err)
	}
	if !first.cert.Equal(again.cert) || first.cert.Equal(other.cert) {
		t.Fatal("CA identity is not task-local and persistent")
	}
	info, _ := os.Stat(filepath.Join(a, "access-ca-key.pem"))
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	raw, _ := os.ReadFile(filepath.Join(a, AuditCABundle))
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("public bundle contains signer")
	}
	cert, err := first.certificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(first.cert)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}

func TestDockerAuditStreamingUpgrade(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = b.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
		_ = b.Flush()
		raw := make([]byte, 4)
		if _, err := io.ReadFull(b, raw); err == nil {
			_, _ = c.Write(raw)
		}
	}))
	defer target.Close()
	_, client, _ := auditTestProxy(t)
	req, _ := http.NewRequest("GET", target.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "test")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	stream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != 101 {
		t.Fatal(resp.Status)
	}
	_, _ = stream.Write([]byte("ping"))
	raw := make([]byte, 4)
	if _, err := io.ReadFull(stream, raw); err != nil || string(raw) != "ping" {
		t.Fatal(string(raw), err)
	}
}

func TestDockerAuditPinnedAndMutualTLSFailWithoutFallback(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer origin.Close()
	p, client, _ := auditTestProxy(t)
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	p.UpstreamTLS = &tls.Config{RootCAs: roots}
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if !state.PeerCertificates[0].Equal(origin.Certificate()) {
			return errors.New("origin certificate pin mismatch")
		}
		return nil
	}
	if resp, err := client.Get(origin.URL); err == nil {
		resp.Body.Close()
		t.Fatal("certificate pin bypassed")
	}
	if hits.Load() != 0 {
		t.Fatal("pinned client reached origin through a fallback")
	}

	mtls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	mtls.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	mtls.StartTLS()
	defer mtls.Close()
	p2, client2, _ := auditTestProxy(t)
	roots2 := x509.NewCertPool()
	roots2.AddCert(mtls.Certificate())
	p2.UpstreamTLS = &tls.Config{RootCAs: roots2}
	resp, err := client2.Get(mtls.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 502 || hits.Load() != 0 {
		t.Fatal("mutual TLS failure was silently bypassed", resp.StatusCode, hits.Load())
	}
}
