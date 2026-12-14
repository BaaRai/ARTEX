package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type filterADBServer struct {
	ln net.Listener

	failTransport string

	mu       sync.Mutex
	reqs     []string
	trailing []byte
}

func startFilterADB(t *testing.T) *filterADBServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &filterADBServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *filterADBServer) record(req string) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
}

func (s *filterADBServer) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func (s *filterADBServer) trailingSnapshot() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.trailing...)
}

func (s *filterADBServer) serveConn(c net.Conn) {
	defer c.Close()
	req, err := ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	switch {
	case string(req) == "host:version":
		_ = ADBWriteOK(c, []byte("0029"))
		s.captureTrailing(c)
	case string(req) == "host:features" || strings.HasPrefix(string(req), "host-serial:"):
		_ = ADBWriteOK(c, []byte("shell_v2,cmd"))
		s.captureTrailing(c)
	case string(req) == "host:devices" || string(req) == "host:devices-l":
		_ = ADBWriteOK(c, []byte("dev-1\tdevice product:a model:a\nother\tdevice product:b model:b\n"))
	case strings.HasPrefix(string(req), "host:tport:serial:"):
		if s.failTransport != "" {
			_ = ADBWriteFail(c, s.failTransport)
			s.captureTrailing(c)
			return
		}
		_, _ = c.Write([]byte("OKAY"))
		_, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0})
		s.serveNext(c)
	case strings.HasPrefix(string(req), "host:transport:"):
		if s.failTransport != "" {
			_ = ADBWriteFail(c, s.failTransport)
			s.captureTrailing(c)
			return
		}
		_, _ = c.Write([]byte("OKAY"))
		s.serveNext(c)
	default:
		_ = ADBWriteFail(c, "fake: unexpected "+string(req))
	}
}

func (s *filterADBServer) captureTrailing(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	extra, _ := io.ReadAll(c)
	if len(extra) > 0 {
		s.mu.Lock()
		s.trailing = append(s.trailing, extra...)
		s.mu.Unlock()
	}
}

func (s *filterADBServer) serveNext(c net.Conn) {
	req, err := ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	s.serveService(c, string(req))
}

func (s *filterADBServer) serveService(c net.Conn, svc string) {
	switch {
	case svc == "host:features":
		_ = ADBWriteOK(c, []byte("shell_v2,cmd"))
		s.captureTrailing(c)
	case strings.HasPrefix(svc, "shell"):
		_, _ = c.Write([]byte("OKAYuid=0\n"))
	case strings.HasPrefix(svc, "exec:"):
		_, _ = c.Write([]byte("OKAYPNG"))
	case strings.HasPrefix(svc, "sync:"):
		_, _ = c.Write([]byte("OKAYsync"))
	case strings.HasPrefix(svc, "tcp:") || strings.HasPrefix(svc, "localabstract:"):
		_, _ = c.Write([]byte("OKAYdevice:" + svc))
	default:
		_ = ADBWriteFail(c, "fake: service denied")
	}
}

// newFilterPair runs relayADBFiltered between one client connection and one
// upstream connection to the fake ADB server.
func newFilterPair(t *testing.T, serial string) (*filterADBServer, net.Conn, *bufio.Reader) {
	t.Helper()
	srv := startFilterADB(t)
	up, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverSide := <-accepted
	_ = ln.Close()
	br := bufio.NewReader(client)
	go func() {
		_, _ = relayADBFiltered(serverSide, bufio.NewReader(serverSide), up, serial)
		_ = serverSide.Close()
		_ = up.Close()
	}()
	t.Cleanup(func() {
		_ = client.Close()
		_ = serverSide.Close()
		_ = up.Close()
	})
	return srv, client, br
}

func sendADB(t *testing.T, w io.Writer, req string) {
	t.Helper()
	if err := ADBWriteRequest(w, []byte(req)); err != nil {
		t.Fatal(err)
	}
}

func readStatus(t *testing.T, r io.Reader) string {
	t.Helper()
	var st [4]byte
	if _, err := io.ReadFull(r, st[:]); err != nil {
		t.Fatal(err)
	}
	return string(st[:])
}

func readFail(t *testing.T, r io.Reader) string {
	t.Helper()
	payload, err := ADBReadLengthPayload(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func TestADBFilterDevicesAndVersion(t *testing.T) {
	_, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:devices-l")
	if st := readStatus(t, br); st != "OKAY" {
		t.Fatalf("devices status = %q", st)
	}
	payload, err := ADBReadLengthPayload(br)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "dev-1") || strings.Contains(string(payload), "other") {
		t.Fatalf("filtered devices = %q", payload)
	}

	_, client2, br2 := newFilterPair(t, "dev-1")
	sendADB(t, client2, "host:version")
	if st := readStatus(t, br2); st != "OKAY" {
		t.Fatalf("version status = %q", st)
	}
	if payload, err := ADBReadLengthPayload(br2); err != nil || string(payload) != "0029" {
		t.Fatalf("version = %q, %v", payload, err)
	}
}

func TestADBFilterDeniesHostKillAndOtherDevice(t *testing.T) {
	srv, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:kill")
	if st := readStatus(t, br); st != "FAIL" {
		t.Fatalf("host:kill status = %q", st)
	}
	if msg := readFail(t, br); msg == "" {
		t.Fatal("host:kill fail message is empty")
	}
	if len(srv.snapshot()) != 0 {
		t.Fatal("host:kill was forwarded to the ADB server")
	}

	srv2, client2, br2 := newFilterPair(t, "dev-1")
	sendADB(t, client2, "host:tport:serial:other")
	if st := readStatus(t, br2); st != "FAIL" {
		t.Fatalf("other-device status = %q", st)
	}
	_ = readFail(t, br2)
	if len(srv2.snapshot()) != 0 {
		t.Fatal("another device transport was forwarded to the ADB server")
	}
}

func TestADBFilterAllowsPinnedTransportShell(t *testing.T) {
	_, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:tport:serial:dev-1")
	ack := make([]byte, 12)
	if _, err := io.ReadFull(br, ack); err != nil {
		t.Fatal(err)
	}
	if string(ack[:4]) != "OKAY" {
		t.Fatalf("tport ack = %q", ack[:4])
	}
	sendADB(t, client, "shell:id")
	if st := readStatus(t, br); st != "OKAY" {
		t.Fatalf("shell status = %q", st)
	}
	out := make([]byte, len("uid=0\n"))
	if _, err := io.ReadFull(br, out); err != nil {
		t.Fatal(err)
	}
	if string(out) != "uid=0\n" {
		t.Fatalf("shell output = %q", out)
	}
}

func TestADBFilterDeniesUnsafeDeviceServices(t *testing.T) {
	srv, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:tport:serial:dev-1")
	ack := make([]byte, 12)
	if _, err := io.ReadFull(br, ack); err != nil {
		t.Fatal(err)
	}
	before := len(srv.snapshot())
	sendADB(t, client, "tcpip:5555")
	if st := readStatus(t, br); st != "FAIL" {
		t.Fatalf("tcpip status = %q", st)
	}
	_ = readFail(t, br)
	if got := srv.snapshot(); len(got) != before {
		t.Fatalf("tcpip forwarded: %v", got)
	}
}

func TestADBFilterDeniesForwardAndHostWithoutSerial(t *testing.T) {
	srv, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:forward:tcp:27042;tcp:27042")
	if st := readStatus(t, br); st != "FAIL" {
		t.Fatalf("host:forward status = %q", st)
	}
	_ = readFail(t, br)
	for _, req := range srv.snapshot() {
		if strings.HasPrefix(req, "host:forward") {
			t.Fatalf("host:forward forwarded: %v", srv.snapshot())
		}
	}

	_, client2, br2 := newFilterPair(t, "")
	sendADB(t, client2, "host:version")
	if st := readStatus(t, br2); st != "FAIL" {
		t.Fatalf("missing serial status = %q", st)
	}
	if msg := readFail(t, br2); !strings.Contains(msg, "ARTEX_ADB_SERIAL") {
		t.Fatalf("missing serial message = %q", msg)
	}
}

func TestADBFilterAllowsDeviceTCPForwardService(t *testing.T) {
	_, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:tport:serial:dev-1")
	ack := make([]byte, 12)
	if _, err := io.ReadFull(br, ack); err != nil {
		t.Fatal(err)
	}
	sendADB(t, client, "tcp:27042")
	if st := readStatus(t, br); st != "OKAY" {
		t.Fatalf("tcp service status = %q", st)
	}
	rest := make([]byte, len("device:tcp:27042"))
	if _, err := io.ReadFull(br, rest); err != nil {
		t.Fatal(err)
	}
	if string(rest) != "device:tcp:27042" {
		t.Fatalf("tcp service output = %q", rest)
	}
}

func TestADBFilterDeniesReverseService(t *testing.T) {
	srv, client, br := newFilterPair(t, "dev-1")
	sendADB(t, client, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(br, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	before := len(srv.snapshot())
	sendADB(t, client, "reverse:forward:tcp:9000;tcp:5037")
	if st := readStatus(t, br); st != "FAIL" {
		t.Fatalf("reverse status = %q", st)
	}
	_ = readFail(t, br)
	if got := srv.snapshot(); len(got) != before {
		t.Fatalf("reverse forwarded upstream: %v", got)
	}
}

func TestADBFilterStopsOnUpstreamTransportFail(t *testing.T) {
	srv := startFilterADB(t)
	srv.failTransport = "device offline"
	up, err := net.Dial("tcp", srv.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverSide := <-accepted
	_ = ln.Close()
	t.Cleanup(func() {
		_ = client.Close()
		_ = serverSide.Close()
		_ = up.Close()
	})

	refusedCh := make(chan bool, 1)
	go func() {
		_, refused := relayADBFiltered(serverSide, bufio.NewReader(serverSide), up, "dev-1")
		_ = serverSide.Close()
		_ = up.Close()
		refusedCh <- refused
	}()

	// Pipeline a device service right after the transport select.
	var buf bytes.Buffer
	_ = ADBWriteRequest(&buf, []byte("host:tport:serial:dev-1"))
	_ = ADBWriteRequest(&buf, []byte("shell:id"))
	if _, err := client.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	if st := readStatus(t, br); st != "FAIL" {
		t.Fatalf("transport fail status = %q", st)
	}
	if msg := readFail(t, br); msg != "device offline" {
		t.Fatalf("transport fail msg = %q", msg)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("expected EOF after upstream transport FAIL")
	}
	if refused := <-refusedCh; !refused {
		t.Fatal("relayADBFiltered returned refused=false on upstream transport FAIL")
	}
	if extra := srv.trailingSnapshot(); len(extra) != 0 {
		t.Fatalf("trailing bytes forwarded after transport FAIL: %q", extra)
	}
	for _, req := range srv.snapshot() {
		if req == "shell:id" {
			t.Fatal("device service forwarded after upstream transport FAIL")
		}
	}
}

func TestADBFilterSingleShotDoesNotForwardTrailingBytes(t *testing.T) {
	srv, client, br := newFilterPair(t, "dev-1")
	var buf bytes.Buffer
	_ = ADBWriteRequest(&buf, []byte("host:version"))
	_ = ADBWriteRequest(&buf, []byte("host:kill"))
	if _, err := client.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if st := readStatus(t, br); st != "OKAY" {
		t.Fatalf("version status = %q", st)
	}
	if payload, err := ADBReadLengthPayload(br); err != nil || string(payload) != "0029" {
		t.Fatalf("version = %q, %v", payload, err)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("expected connection close after single-shot host:version")
	}
	// Allow fake server's captureTrailing to finish.
	time.Sleep(250 * time.Millisecond)
	if extra := srv.trailingSnapshot(); len(extra) != 0 {
		t.Fatalf("pipelined bytes after host:version reached upstream: %q", extra)
	}

	// Post-transport host:features must also be single-shot.
	srv2, client2, br2 := newFilterPair(t, "dev-1")
	sendADB(t, client2, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(br2, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	var buf2 bytes.Buffer
	_ = ADBWriteRequest(&buf2, []byte("host:features"))
	_ = ADBWriteRequest(&buf2, []byte("reboot:"))
	if _, err := client2.Write(buf2.Bytes()); err != nil {
		t.Fatal(err)
	}
	if st := readStatus(t, br2); st != "OKAY" {
		t.Fatalf("post-transport features status = %q", st)
	}
	if payload, err := ADBReadLengthPayload(br2); err != nil || string(payload) != "shell_v2,cmd" {
		t.Fatalf("post-transport features = %q, %v", payload, err)
	}
	if _, err := br2.ReadByte(); err == nil {
		t.Fatal("expected connection close after single-shot post-transport host:features")
	}
	time.Sleep(250 * time.Millisecond)
	if extra := srv2.trailingSnapshot(); len(extra) != 0 {
		t.Fatalf("pipelined bytes after post-transport host:features reached upstream: %q", extra)
	}
}

func TestProxyRejectsHTTPConnectToADBEndpointInScopeCIDR(t *testing.T) {
	var logBuf bytes.Buffer
	logger := NewEgressLogger("t-adb", "", &logBuf)
	pol, err := NewEgressPolicy("t-adb", nil, []string{"127.0.0.0/8"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	ep := netip.MustParseAddrPort("127.0.0.1:5037")
	pol.ADBEndpoints = []netip.AddrPort{ep}
	pol.ADBSerial = "dev-1"
	var dials atomic.Int32
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, fmt.Errorf("unexpected dial to %s", addr)
	}

	proxy := NewEgressProxy(pol)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = proxy.httpServer.Serve(ln) }()
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = ln.Close()
	})

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT 127.0.0.1:5037 HTTP/1.1\r\nHost: 127.0.0.1:5037\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP CONNECT status = %d, want 403", resp.StatusCode)
	}
	if dials.Load() != 0 {
		t.Fatalf("HTTP CONNECT dialed ADB endpoint %d times, want 0", dials.Load())
	}
	var entry EgressLogEntry
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
		t.Fatalf("decode egress log %q: %v", logBuf.String(), err)
	}
	if entry.Decision != "deny_adb" {
		t.Fatalf("egress log decision = %q, want deny_adb", entry.Decision)
	}
}
