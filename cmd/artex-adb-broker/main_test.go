package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type testADBServer struct {
	ln net.Listener

	mu   sync.Mutex
	reqs []string
}

func startTestADBServer(t *testing.T) *testADBServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testADBServer{ln: ln}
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

func (s *testADBServer) record(req string) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
}

func (s *testADBServer) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func (s *testADBServer) serveConn(c net.Conn) {
	defer c.Close()
	req, err := sandbox.ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	switch {
	case string(req) == "host:version":
		_ = sandbox.ADBWriteOK(c, []byte("0029"))
	case string(req) == "host:devices" || string(req) == "host:devices-l":
		_ = sandbox.ADBWriteOK(c, []byte("dev-1\tdevice product:a model:a\nother\tdevice product:b model:b\n"))
	case strings.HasPrefix(string(req), "host:tport:serial:"):
		_, _ = c.Write([]byte("OKAY"))
		_, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0})
		s.serveNext(c)
	case strings.HasPrefix(string(req), "host:transport:"):
		_, _ = c.Write([]byte("OKAY"))
		s.serveNext(c)
	default:
		_ = sandbox.ADBWriteFail(c, "fake: unexpected "+string(req))
	}
}

func (s *testADBServer) serveNext(c net.Conn) {
	req, err := sandbox.ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	switch {
	case strings.HasPrefix(string(req), "shell"):
		_, _ = c.Write([]byte("OKAYuid=0\n"))
	case strings.HasPrefix(string(req), "exec:"):
		_, _ = c.Write([]byte("OKAYPNG"))
	case strings.HasPrefix(string(req), "tcp:") || strings.HasPrefix(string(req), "localabstract:"):
		_, _ = c.Write([]byte("OKAY"))
		_, _ = io.Copy(c, c)
	default:
		_, _ = c.Write([]byte("FAIL000efake: service denied"))
	}
}

type testSocksProxy struct {
	ln net.Listener

	mu      sync.Mutex
	targets []string
}

func (p *testSocksProxy) targetSnapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

func startTestSocks(t *testing.T) *testSocksProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testSocksProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *testSocksProxy) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	up, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, c)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func startTestBroker(t *testing.T) (adb *testADBServer, socks *testSocksProxy, addr string, b *broker) {
	t.Helper()
	adb = startTestADBServer(t)
	socks = startTestSocks(t)
	ep := adb.ln.Addr().(*net.TCPAddr)
	endpoint := netip.MustParseAddrPort(net.JoinHostPort(ep.IP.String(), strconv.Itoa(ep.Port)))
	b = &broker{
		endpoint:  endpoint,
		proxyAddr: socks.ln.Addr().String(),
		serial:    "dev-1",
		forwards:  map[int]*forward{},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go b.serve(ln)
	return adb, socks, ln.Addr().String(), b
}

func dialBroker(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func brokerSend(t *testing.T, c net.Conn, req string) {
	t.Helper()
	if err := sandbox.ADBWriteRequest(c, []byte(req)); err != nil {
		t.Fatal(err)
	}
}

func brokerReadStatus(t *testing.T, c net.Conn) string {
	t.Helper()
	var st [4]byte
	if _, err := io.ReadFull(c, st[:]); err != nil {
		t.Fatal(err)
	}
	return string(st[:])
}

func brokerReadFail(t *testing.T, c net.Conn) string {
	t.Helper()
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func TestBrokerRejectsDangerousHostAndDeviceCommands(t *testing.T) {
	adb, socks, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:kill")
	if st := brokerReadStatus(t, c); st != "FAIL" {
		t.Fatalf("host:kill status = %q", st)
	}
	_ = brokerReadFail(t, c)
	if got := adb.snapshot(); len(got) != 0 {
		t.Fatalf("host:kill reached the ADB server: %v", got)
	}
	if got := socks.targetSnapshot(); len(got) != 0 {
		t.Fatalf("host:kill dialed the proxy: %v", got)
	}

	c2 := dialBroker(t, addr)
	brokerSend(t, c2, "host:tport:serial:other")
	if st := brokerReadStatus(t, c2); st != "FAIL" {
		t.Fatalf("other-device status = %q", st)
	}
	_ = brokerReadFail(t, c2)
	if got := adb.snapshot(); len(got) != 0 {
		t.Fatalf("another device transport reached the ADB server: %v", got)
	}

	c3 := dialBroker(t, addr)
	brokerSend(t, c3, "host:tport:serial:dev-1")
	ack := make([]byte, 12)
	if _, err := io.ReadFull(c3, ack); err != nil || string(ack[:4]) != "OKAY" {
		t.Fatalf("tport ack = %q, %v", ack, err)
	}
	brokerSend(t, c3, "tcpip:5555")
	if st := brokerReadStatus(t, c3); st != "FAIL" {
		t.Fatalf("tcpip status = %q", st)
	}
	_ = brokerReadFail(t, c3)
	for _, req := range adb.snapshot() {
		if req == "tcpip:5555" {
			t.Fatal("tcpip reached the ADB server")
		}
	}

	c4 := dialBroker(t, addr)
	brokerSend(t, c4, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c4, ack); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c4, "reboot:")
	if st := brokerReadStatus(t, c4); st != "FAIL" {
		t.Fatalf("reboot status = %q", st)
	}
	_ = brokerReadFail(t, c4)
}

func TestBrokerFiltersDevicesAndAllowsShell(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:devices-l")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("devices status = %q", st)
	}
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "dev-1") || strings.Contains(string(payload), "other") {
		t.Fatalf("devices payload = %q", payload)
	}

	c2 := dialBroker(t, addr)
	brokerSend(t, c2, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c2, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c2, "shell,id")
	if st := brokerReadStatus(t, c2); st != "OKAY" {
		t.Fatalf("shell status = %q", st)
	}
	out := make([]byte, len("uid=0\n"))
	if _, err := io.ReadFull(c2, out); err != nil {
		t.Fatal(err)
	}
	if string(out) != "uid=0\n" {
		t.Fatalf("shell output = %q", out)
	}
	_ = adb
}

func TestBrokerLocalForwardThroughSOCKS5(t *testing.T) {
	adb, socks, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c, "host:forward:tcp:0;tcp:27042")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward ack = %q", st)
	}
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward reply = %q", st)
	}
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(string(payload))
	if err != nil || port <= 0 || port > 65535 {
		t.Fatalf("forward port = %q", payload)
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local forward: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read forward echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("forward echo = %q", echo)
	}

	// Every upstream connection must go to the exact configured ADB endpoint
	// through SOCKS5, never directly.
	wantTarget := adb.ln.Addr().String()
	seenTarget := false
	for _, target := range socks.targetSnapshot() {
		if target != wantTarget {
			t.Fatalf("SOCKS5 CONNECT target = %q, want %q", target, wantTarget)
		}
		seenTarget = true
	}
	if !seenTarget {
		t.Fatal("forward tunnel did not use the SOCKS5 proxy")
	}

	lc := dialBroker(t, addr)
	brokerSend(t, lc, "host:list-forward")
	if st := brokerReadStatus(t, lc); st != "OKAY" {
		t.Fatalf("list-forward status = %q", st)
	}
	list, err := sandbox.ADBReadLengthPayload(lc)
	if err != nil {
		t.Fatal(err)
	}
	want := "dev-1 tcp:" + strconv.Itoa(port) + " tcp:27042\n"
	if string(list) != want {
		t.Fatalf("list-forward = %q, want %q", list, want)
	}

	kc := dialBroker(t, addr)
	brokerSend(t, kc, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(kc, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, kc, "host:killforward:tcp:"+strconv.Itoa(port))
	killAck := make([]byte, 8)
	if _, err := io.ReadFull(kc, killAck); err != nil {
		t.Fatal(err)
	}
	if string(killAck) != "OKAYOKAY" {
		t.Fatalf("killforward ack = %q", killAck)
	}
	if conn2, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond); err == nil {
		_ = conn2.Close()
		t.Fatal("forward listener still accepts after killforward")
	}
}
