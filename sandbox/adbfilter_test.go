package sandbox

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

type filterADBServer struct {
	ln net.Listener

	mu   sync.Mutex
	reqs []string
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
	case string(req) == "host:devices" || string(req) == "host:devices-l":
		_ = ADBWriteOK(c, []byte("dev-1\tdevice product:a model:a\nother\tdevice product:b model:b\n"))
	case strings.HasPrefix(string(req), "host:tport:serial:"):
		_, _ = c.Write([]byte("OKAY"))
		_, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0})
		s.serveNext(c)
	case strings.HasPrefix(string(req), "host:transport:"):
		_, _ = c.Write([]byte("OKAY"))
		s.serveNext(c)
	default:
		_ = ADBWriteFail(c, "fake: unexpected "+string(req))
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
