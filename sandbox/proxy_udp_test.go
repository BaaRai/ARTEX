package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// socksUDPAssociateClient performs greeting + UDP ASSOCIATE and returns the
// still-open control conn plus the relay address to send datagrams to.
func socksUDPAssociateClient(t *testing.T, socksAddr string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	sc, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := sc.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("greet reply %x err=%v", greet, err)
	}
	if _, err := sc.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("associate req: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(sc, head); err != nil || head[1] != 0x00 || head[3] != 0x01 {
		t.Fatalf("associate reply %x err=%v", head, err)
	}
	ipb := make([]byte, 4)
	if _, err := io.ReadFull(sc, ipb); err != nil {
		t.Fatalf("associate bnd ip: %v", err)
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(sc, pb); err != nil {
		t.Fatalf("associate bnd port: %v", err)
	}
	_ = sc.SetDeadline(time.Time{})
	return sc, &net.UDPAddr{IP: net.IP(ipb), Port: int(binary.BigEndian.Uint16(pb))}
}

func TestSOCKS5UDPAssociateRelaysScopedTarget(t *testing.T) {
	// UDP echo server standing in for the in-scope target.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, src, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], src)
		}
	}()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port

	var logBuf bytes.Buffer
	logger := NewEgressLogger("task-udp", "", &logBuf)
	// 127.0.0.1/32 in scope so the literal-IP target is allowed; 10.0.0.0/8 is not.
	pol, err := NewEgressPolicy("task-udp", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	ep := NewEgressProxy(pol)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	// --- Allowed target: echo round-trips through the relay. ---
	ctrl, relayAddr := socksUDPAssociateClient(t, socksLn.Addr().String())
	defer ctrl.Close()
	uc, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()

	wrap := func(ip net.IP, port int, payload string) []byte {
		v4 := ip.To4()
		b := []byte{0, 0, 0, 0x01, v4[0], v4[1], v4[2], v4[3], byte(port >> 8), byte(port)}
		return append(b, payload...)
	}
	if _, err := uc.Write(wrap(net.IPv4(127, 0, 0, 1), echoPort, "ping")); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	rb := make([]byte, 2048)
	n, err := uc.Read(rb)
	if err != nil {
		t.Fatalf("no reply from allowed UDP target: %v", err)
	}
	// Reply header for an IPv4 dst is 10 bytes; payload follows.
	if n < 10 || string(rb[10:n]) != "ping" {
		t.Fatalf("relayed reply = %q (n=%d), want payload \"ping\"", rb[:n], n)
	}

	// --- Denied target: out-of-scope dst is dropped, no reply, logged deny. ---
	if _, err := uc.Write(wrap(net.IPv4(10, 0, 0, 1), 161, "nope")); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n2, err := uc.Read(rb); err == nil {
		t.Fatalf("out-of-scope UDP target unexpectedly replied %q", rb[:n2])
	}

	// Allow (echo target) and deny (10.0.0.1) must both be in the audit log.
	time.Sleep(50 * time.Millisecond)
	logs := logBuf.String()
	if !strings.Contains(logs, `"protocol":"socks5-udp"`) || !strings.Contains(logs, `"decision":"allow"`) {
		t.Fatalf("missing udp allow record:\n%s", logs)
	}
	if !strings.Contains(logs, `"decision":"deny"`) || !strings.Contains(logs, `"host":"10.0.0.1"`) {
		t.Fatalf("missing udp deny record for 10.0.0.1:\n%s", logs)
	}
}

func TestParseEncodeSOCKSUDPRoundTrip(t *testing.T) {
	cases := []struct {
		host string
		port int
	}{
		{"127.0.0.1", 161},
		{"8.8.8.8", 53},
		{"example.test", 123},
	}
	for _, tc := range cases {
		enc := encodeSOCKSUDP(tc.host, tc.port, []byte("DATA"))
		host, port, payload, ok := parseSOCKSUDP(enc)
		if !ok || host != tc.host || port != tc.port || string(payload) != "DATA" {
			t.Fatalf("roundtrip %v: got host=%q port=%d payload=%q ok=%v", tc, host, port, payload, ok)
		}
	}
	// Fragmented datagrams (FRAG != 0) are rejected.
	if _, _, _, ok := parseSOCKSUDP([]byte{0, 0, 0x01, 0x01, 127, 0, 0, 1, 0, 161}); ok {
		t.Fatal("fragmented datagram was not rejected")
	}
}
