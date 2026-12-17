package sandbox

// egress_guard_pep_posture_test.go — unit coverage for the egress-guard PEP
// posture check (PR6). A fake 3-plane PEP is built in-process:
//
//	Plane 1  an HTTP proxy that 200s in-scope requests, 403s destructive
//	         verbs and out-of-scope hosts, and tunnels CONNECT to an
//	         HTTPS endpoint (curl runs with -k, so any cert works);
//	Plane 2  a UDP DNS server answering NOERROR for the scope domain and
//	         REFUSED for everything else;
//	Plane 3  a minimal SOCKS5 server that connects in-scope targets and
//	         refuses the IMDS address (and, in the leaky variant, allows
//	         everything — proving the checker reports leaks);
//	Ledger   written by the vendored Python AuditChainWriter.
//
// The real egress-guard/pep_posture.sh is then executed against it: the
// all-pass variant must exit 0 reporting every plane, while a tampered
// ledger, a missing ledger and a leaky SOCKS5 plane must each exit 1 with
// the right failure line — fail closed, like the guard itself.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakePEP is the in-process 3-plane PEP the posture script runs against.
type fakePEP struct {
	httpProxy string // host:port of the Plane 1 HTTP proxy
	dns       string // host:port of the Plane 2 DNS server
	socks     string // host:port of the Plane 3 SOCKS5 server
}

func startFakePEP(t *testing.T, leakySOCKS bool) fakePEP {
	t.Helper()
	const scope = "example.com"

	// ── Plane 1: HTTP proxy with scope enforcement + CONNECT tunneling ──
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if r.Method == http.MethodConnect {
			host = r.URL.Hostname()
			if host != scope {
				http.Error(w, "out of scope", http.StatusForbidden)
				return
			}
			tunnelHTTPS(t, w, r)
			return
		}
		if host != scope {
			http.Error(w, "out of scope", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodDelete {
			http.Error(w, "destructive verb denied", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))

	// ── Plane 2: DNS, NOERROR for the scope, REFUSED otherwise ──
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if len(q) < 17 {
				continue
			}
			// Walk the QNAME to decide the answer; the reply itself only
			// needs the right RCODE (the script reads data[3]&0x0F).
			rcode := byte(5) // REFUSED
			labels, i := []string{}, 12
			for i < len(q) && q[i] != 0 {
				l := int(q[i])
				if i+1+l >= len(q) {
					break
				}
				labels = append(labels, string(q[i+1:i+1+l]))
				i += 1 + l
			}
			if strings.Join(labels, ".") == scope {
				rcode = 0 // NOERROR
			}
			resp := []byte{q[0], q[1], 0x81, rcode, 0, 1, 0, 0, 0, 0, 0, 0}
			resp = append(resp, q[12:]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })

	// ── Plane 3: minimal SOCKS5 CONNECT server ──
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := socksLn.Accept()
			if err != nil {
				return
			}
			go serveFakeSOCKS(conn, scope, leakySOCKS)
		}
	}()
	t.Cleanup(func() { _ = socksLn.Close() })

	return fakePEP{
		httpProxy: strings.TrimPrefix(proxy.URL, "http://"),
		dns:       pc.LocalAddr().String(),
		socks:     socksLn.Addr().String(),
	}
}

// tunnelHTTPS answers a successful CONNECT and serves plain 200 over TLS
// inside the tunnel (curl runs with -k, so the self-signed cert is fine).
func tunnelHTTPS(t *testing.T, w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
	_ = rw.Flush()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	// Read through the hijacked bufio: curl's ClientHello may already sit in
	// the buffer, and tls.Server over the raw conn would never see it.
	tlsConn := tls.Server(&bufioConn{Conn: conn, br: rw.Reader},
		&tls.Config{Certificates: []tls.Certificate{proxyTunnelCert(t)}})
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		t.Logf("[tunnel] TLS handshake failed: %v", err)
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(tlsConn))
	if err != nil {
		t.Logf("[tunnel] read tunneled request: %v", err)
		return
	}
	if req.Method == http.MethodDelete {
		_, _ = tlsConn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	_, _ = tlsConn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
}

// serveFakeSOCKS speaks just enough SOCKS5 CONNECT for curl.
func serveFakeSOCKS(conn net.Conn, scope string, leaky bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	greet := make([]byte, 2)
	if _, err := readFull(conn, greet); err != nil { // VER, NMETHODS
		return
	}
	methods := make([]byte, greet[1])
	if _, err := readFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil { // no auth
		return
	}
	head := make([]byte, 4)
	if _, err := readFull(conn, head); err != nil {
		return
	}
	atyp := head[3]
	var host string
	switch atyp {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := readFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3: // domain
		l := make([]byte, 1)
		if _, err := readFull(conn, l); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := readFull(conn, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	port := make([]byte, 2)
	if _, err := readFull(conn, port); err != nil {
		return
	}
	inScope := host == scope
	if leaky {
		inScope = true // the leaky variant allows EVERYTHING, IMDS included
	}
	if !inScope {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // refused
		return
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 10, 0, 0, 1, 0, 80}); err != nil {
		return
	}
	// Consume the HTTP request headers, then answer with a plain 200 so the
	// script's curl sees an in-scope SOCKS5 allow.
	buf := make([]byte, 4096)
	_, _ = conn.Read(buf)
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
}

// postureEnv builds the script's environment for a given PEP and ledger.
func postureEnv(pep fakePEP, ledger, pepRoot string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"PEP_HTTP=" + pep.httpProxy,
		"PEP_DNS=" + pep.dns,
		"PEP_SOCKS=" + pep.socks,
		"PEP_SCOPE_DOMAIN=example.com",
		"PEP_OUT_DOMAIN=iana.org",
		"PEP_LEDGER=" + ledger,
		"PEP_PYTHON_MODULE_DIR=" + pepRoot,
		"PEP_TIMEOUT=10",
	}
}

func runPostureScript(t *testing.T, env []string) (string, int) {
	t.Helper()
	requirePython(t)
	pepModuleRoot(t) // skip early when the vendored pep module is absent
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not on PATH: the posture script drives curl")
	}
	cmd := exec.Command("bash", filepath.Join("..", "egress-guard", "pep_posture.sh"))
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("posture script failed to run: %v\n%s", err, out.String())
	}
	return out.String(), code
}

// TestEgressGuardPEPPostureAllPlanesPass: a well-behaved PEP passes every
// plane check plus the ledger check (exit 0).
func TestEgressGuardPEPPostureAllPlanesPass(t *testing.T) {
	dir := t.TempDir()
	pep := startFakePEP(t, false)
	ledger := writePythonLedger(t, dir)
	out, code := runPostureScript(t, postureEnv(pep, ledger, pepModuleRoot(t)))
	if code != 0 {
		t.Fatalf("posture script exited %d:\n%s", code, out)
	}
	for _, want := range []string{
		"plane1 HTTP allow",
		"plane1 HTTPS CONNECT allow",
		"plane1 destructive verb blocked",
		"plane1 out-of-scope blocked",
		"plane2 DNS allow",
		"plane2 DNS refusal",
		"plane3 SOCKS5 allow",
		"plane3 SOCKS5 IMDS block",
		"audit ledger integrity: valid",
	} {
		if !strings.Contains(out, "PASS: "+want) {
			t.Fatalf("posture output missing PASS %q:\n%s", want, out)
		}
	}
}

// TestEgressGuardPEPPostureFailsOnTamperedLedger: a 1-byte edit must fail the
// posture check (exit 1), naming the audit failure.
func TestEgressGuardPEPPostureFailsOnTamperedLedger(t *testing.T) {
	dir := t.TempDir()
	pep := startFakePEP(t, false)
	ledger := writePythonLedger(t, dir)
	tampered := tamperLines(t, ledger, 1, `"BOOT"`, `"B00T"`)
	out, code := runPostureScript(t, postureEnv(pep, tampered, pepModuleRoot(t)))
	if code == 0 {
		t.Fatalf("tampered ledger passed the posture check:\n%s", out)
	}
	if !strings.Contains(out, "audit ledger integrity") {
		t.Fatalf("posture output does not blame the audit ledger:\n%s", out)
	}
}

// TestEgressGuardPEPPostureFailsOnMissingLedger: no ledger (or an empty one)
// fails closed — a PEP that never wrote its BOOT entry is not healthy.
func TestEgressGuardPEPPostureFailsOnMissingLedger(t *testing.T) {
	pep := startFakePEP(t, false)
	out, code := runPostureScript(t, postureEnv(pep, filepath.Join(t.TempDir(), "absent.jsonl"), pepModuleRoot(t)))
	if code == 0 {
		t.Fatalf("missing ledger passed the posture check:\n%s", out)
	}
	if !strings.Contains(out, "missing or empty") {
		t.Fatalf("posture output does not report the missing ledger:\n%s", out)
	}
}

// TestEgressGuardPEPPostureFailsOnIMDSLeak: a PEP whose SOCKS5 plane lets the
// IMDS address through must be reported as a leak (exit 1, plane3 line).
func TestEgressGuardPEPPostureFailsOnIMDSLeak(t *testing.T) {
	dir := t.TempDir()
	pep := startFakePEP(t, true)
	ledger := writePythonLedger(t, dir)
	out, code := runPostureScript(t, postureEnv(pep, ledger, pepModuleRoot(t)))
	if code == 0 {
		t.Fatalf("leaky SOCKS5 plane passed the posture check:\n%s", out)
	}
	if !strings.Contains(out, "plane3 SOCKS5 IMDS block") ||
		!strings.Contains(out, "LEAK") {
		t.Fatalf("posture output does not report the IMDS leak:\n%s", out)
	}
}

// ── small helpers ──────────────────────────────────────────────────────────

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// bufioConn is a net.Conn whose Reads come from the hijacked bufio.Reader
// (bytes curl sent before the TLS layer took over) and whose Writes go to
// the raw connection.
type bufioConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufioConn) Read(p []byte) (int, error) { return c.br.Read(p) }

// proxyTunnelCert builds the throwaway self-signed certificate the CONNECT
// tunnel serves (reuses the package's testCert helper; curl runs with -k so
// the cert is never validated).
func proxyTunnelCert(t *testing.T) tls.Certificate {
	t.Helper()
	certPEM, keyPEM := testCert(t, true)
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
