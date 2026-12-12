package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startSOCKSProxy serves SOCKS5 on loopback with 127.0.0.1/32 in scope and
// returns its address plus the audit log buffer.
func startSOCKSProxy(t *testing.T, udpEnabled bool) (string, *lockedBuffer) {
	return startSOCKSProxyWith(t, udpEnabled, "127.0.0.1/32", 0)
}

func startSOCKSProxyWith(t *testing.T, udpEnabled bool, scopeCIDR string, maxConcurrent int) (string, *lockedBuffer) {
	t.Helper()
	auditLog := &lockedBuffer{}
	policy, err := NewEgressPolicy("udp-test", nil, []string{scopeCIDR}, NewEgressLogger("udp-test", "", auditLog))
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	proxy := NewEgressProxy(policy)
	proxy.UDPEnabled = udpEnabled
	proxy.UDPBounds = UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second, MaxConcurrent: maxConcurrent}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = listener.Close() })
	go func() { _ = proxy.ServeSOCKS5(ctx, listener) }()
	return listener.Addr().String(), auditLog
}

// socksRequest performs the greeting and sends a request, returning the
// control conn and the 10-byte IPv4 reply.
func socksRequest(t *testing.T, proxyAddr string, cmd byte, dst *net.UDPAddr) (net.Conn, []byte) {
	t.Helper()
	control, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := control.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greet: %v", err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(control, greeting); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	request := []byte{0x05, cmd, 0x00, 0x01}
	request = append(request, dst.IP.To4()...)
	request = binary.BigEndian.AppendUint16(request, uint16(dst.Port))
	if _, err := control.Write(request); err != nil {
		t.Fatalf("write request: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return control, reply
}

func TestSOCKS5_UDPAssociate_RefusedWhenDisabled(t *testing.T) {
	proxyAddr, _ := startSOCKSProxy(t, false)
	_, reply := socksRequest(t, proxyAddr, 0x03, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	if reply[1] != 0x07 {
		t.Fatalf("reply = %v, want rep 0x07", reply)
	}
}

func TestSOCKS5_UDPAssociate_RelaysWhenEnabled(t *testing.T) {
	proxyAddr, auditLog := startSOCKSProxy(t, true)
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client udp: %v", err)
	}
	t.Cleanup(func() { _ = clientUDP.Close() })

	_, reply := socksRequest(t, proxyAddr, 0x03, clientUDP.LocalAddr().(*net.UDPAddr))
	if reply[1] != 0x00 {
		t.Fatalf("reply = %v, want success", reply)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	if relayAddr.IP.IsUnspecified() {
		relayAddr.IP = net.IPv4(127, 0, 0, 1)
	}

	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("snmp-get")), relayAddr); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	select {
	case payload := <-received:
		if string(payload) != "snmp-get" {
			t.Fatalf("upstream payload = %q", payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never received datagram")
	}

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(auditLog.String(), `"protocol":"udp"`) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if entries := auditLog.String(); !strings.Contains(entries, `"protocol":"udp"`) || !strings.Contains(entries, `"decision":"allow"`) {
		t.Fatalf("no udp allow audit row in %q", entries)
	} else if !strings.Contains(entries, `"resolved_ip":"127.0.0.1"`) {
		t.Fatalf("allow row lacks resolved_ip in %q", entries)
	}
}

func TestSOCKS5_Connect_StillWorks(t *testing.T) {
	proxyAddr, _ := startSOCKSProxy(t, true)
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("hi"))
	}()
	targetAddr := target.Addr().(*net.TCPAddr)
	control, reply := socksRequest(t, proxyAddr, 0x01, &net.UDPAddr{IP: targetAddr.IP, Port: targetAddr.Port})
	if reply[1] != 0x00 {
		t.Fatalf("connect reply = %v", reply)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(control, greeting); err != nil || string(greeting) != "hi" {
		t.Fatalf("relayed = %q err=%v", greeting, err)
	}
}

func TestSOCKS5_UDPAssociate_DropsOutOfScopeAndLogsDeny(t *testing.T) {
	proxyAddr, auditLog := startSOCKSProxyWith(t, true, "10.99.0.0/16", 0)
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client udp: %v", err)
	}
	t.Cleanup(func() { _ = clientUDP.Close() })
	_, reply := socksRequest(t, proxyAddr, 0x03, clientUDP.LocalAddr().(*net.UDPAddr))
	if reply[1] != 0x00 {
		t.Fatalf("reply = %v, want success", reply)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	if relayAddr.IP.IsUnspecified() {
		relayAddr.IP = net.IPv4(127, 0, 0, 1)
	}
	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("nope")), relayAddr); err != nil {
		t.Fatalf("send datagram: %v", err)
	}

	select {
	case payload := <-received:
		t.Fatalf("out-of-scope datagram reached upstream: %q", payload)
	case <-time.After(500 * time.Millisecond):
	}
	entries := auditLog.String()
	if !strings.Contains(entries, `"protocol":"udp","decision":"deny"`) {
		t.Fatalf("no udp deny row in %q", entries)
	}
	if strings.Contains(entries, `"decision":"allow"`) {
		t.Fatalf("unexpected allow row in %q", entries)
	}
}

func TestSOCKS5_UDPAssociate_EnforcesMaxConcurrent(t *testing.T) {
	proxyAddr, _ := startSOCKSProxyWith(t, true, "127.0.0.1/32", 1)
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}

	first, reply := socksRequest(t, proxyAddr, 0x03, dst)
	if reply[1] != 0x00 {
		t.Fatalf("first reply = %v, want success", reply)
	}
	_, reply = socksRequest(t, proxyAddr, 0x03, dst)
	if reply[1] != 0x01 {
		t.Fatalf("second reply = %v, want rep 0x01", reply)
	}

	_ = first.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, reply = socksRequest(t, proxyAddr, 0x03, dst)
		if reply[1] == 0x00 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if reply[1] != 0x00 {
		t.Fatalf("third reply = %v, want success after first closed (counter leak?)", reply)
	}
}
