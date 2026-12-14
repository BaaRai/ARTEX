package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type recordedDatagram struct {
	host string
	port int
	dir  string
	size int
}

type datagramRecorder struct {
	mu      sync.Mutex
	records []recordedDatagram
}

func (r *datagramRecorder) record(host string, port int, dir string, size int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, recordedDatagram{host, port, dir, size})
}

func (r *datagramRecorder) count(dir string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, rec := range r.records {
		if rec.dir == dir {
			total++
		}
	}
	return total
}

func buildClientDatagram(dst *net.UDPAddr, payload []byte) []byte {
	pkt := []byte{0, 0, 0, 0x01}
	pkt = append(pkt, dst.IP.To4()...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(dst.Port))
	return append(pkt, payload...)
}

// startAssociation runs HandleUDPAssociate against a loopback TCP control
// connection and returns the client-side control conn, a UDP socket for the
// client, and the relay address learned from the SOCKS5 reply.
func startAssociation(t *testing.T, cfg UDPRelayConfig) (net.Conn, *net.UDPConn, *net.UDPAddr, chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	t.Cleanup(func() { _ = clientUDP.Close() })
	clientPort := clientUDP.LocalAddr().(*net.UDPAddr).Port

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		serverConn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		HandleUDPAssociate(context.Background(), cfg, serverConn, 0x01, "127.0.0.1", clientPort)
	}()

	control, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial control: %v", err)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetReadDeadline(time.Now().Add(3 * time.Second))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 || reply[3] != 0x01 {
		t.Fatalf("unexpected reply: %v", reply)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	return control, clientUDP, relayAddr, finished
}

func startFakeUpstream(t *testing.T, echo bool) (*net.UDPConn, chan []byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	received := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			received <- append([]byte(nil), buf[:n]...)
			if echo {
				_, _ = conn.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), from)
			}
		}
	}()
	return conn, received
}

func allowAllResolve(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	return &net.UDPAddr{IP: net.ParseIP(host).To4(), Port: port}, nil
}

func baseConfig(recorder *datagramRecorder) UDPRelayConfig {
	return UDPRelayConfig{
		MaxDatagrams: 100,
		MaxBytes:     1 << 20,
		IdleTimeout:  5 * time.Second,
		Resolve:      allowAllResolve,
		OnDatagram:   recorder.record,
	}
}

func TestParseSOCKS5UDPHeader_IPv4RoundTrip(t *testing.T) {
	packet, err := buildSOCKS5UDPPacket(net.IPv4(10, 1, 2, 3), 161, []byte("hello"))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	atyp, host, port, payload, err := parseSOCKS5UDPHeader(packet)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if atyp != 0x01 || host != "10.1.2.3" || port != 161 || string(payload) != "hello" {
		t.Fatalf("got atyp=%d host=%s port=%d payload=%q", atyp, host, port, payload)
	}
}

func TestParseSOCKS5UDPHeader_RejectsFragAndIPv6(t *testing.T) {
	fragmented := []byte{0, 0, 0x01, 0x01, 10, 0, 0, 1, 0, 161, 'x'}
	if _, _, _, _, err := parseSOCKS5UDPHeader(fragmented); !errors.Is(err, errSOCKS5UDPFragmented) {
		t.Fatalf("FRAG!=0: want errSOCKS5UDPFragmented, got %v", err)
	}
	ipv6 := append([]byte{0, 0, 0, 0x04}, make([]byte, 16)...)
	ipv6 = append(ipv6, 0, 161, 'x')
	if _, _, _, _, err := parseSOCKS5UDPHeader(ipv6); !errors.Is(err, errSOCKS5UDPUnsupportedAtyp) {
		t.Fatalf("IPv6: want errSOCKS5UDPUnsupportedAtyp, got %v", err)
	}
}

func TestHandleUDPAssociate_ForwardsAndRecords(t *testing.T) {
	upstream, received := startFakeUpstream(t, true)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)
	recorder := &datagramRecorder{}
	_, clientUDP, relayAddr, _ := startAssociation(t, baseConfig(recorder))

	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("ping")), relayAddr); err != nil {
		t.Fatalf("client write: %v", err)
	}
	select {
	case got := <-received:
		if string(got) != "ping" {
			t.Fatalf("upstream got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream received nothing")
	}

	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := clientUDP.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	_, host, port, payload, err := parseSOCKS5UDPHeader(buf[:n])
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	if host != "127.0.0.1" || port != upstreamAddr.Port || string(payload) != "ECHO:ping" {
		t.Fatalf("reply host=%s port=%d payload=%q", host, port, payload)
	}
	if recorder.count("c2s") != 1 || recorder.count("s2c") != 1 {
		t.Fatalf("records c2s=%d s2c=%d", recorder.count("c2s"), recorder.count("s2c"))
	}
}

func TestHandleUDPAssociate_DropsOutOfScope(t *testing.T) {
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)
	recorder := &datagramRecorder{}
	cfg := baseConfig(recorder)
	cfg.Resolve = func(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
		return nil, errors.New("out of scope")
	}
	_, clientUDP, relayAddr, _ := startAssociation(t, cfg)

	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("nope")), relayAddr); err != nil {
		t.Fatalf("client write: %v", err)
	}
	select {
	case got := <-received:
		t.Fatalf("upstream received %q for denied destination", got)
	case <-time.After(500 * time.Millisecond):
	}
	if recorder.count("c2s") != 0 {
		t.Fatalf("denied datagram was recorded as c2s")
	}
}

func TestHandleUDPAssociate_DropsUnsolicitedSource(t *testing.T) {
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)
	recorder := &datagramRecorder{}
	_, clientUDP, relayAddr, _ := startAssociation(t, baseConfig(recorder))

	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("hi")), relayAddr); err != nil {
		t.Fatalf("client write: %v", err)
	}
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream received nothing")
	}

	// A socket the association never sent to tries to inject a reply.
	sendAddr := learnRelayUpstreamAddr(t, clientUDP, relayAddr)
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("stranger listen: %v", err)
	}
	t.Cleanup(func() { _ = stranger.Close() })
	if _, err := stranger.WriteToUDP([]byte("spoof"), sendAddr); err != nil {
		t.Fatalf("stranger write: %v", err)
	}

	_ = clientUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, _, err := clientUDP.ReadFromUDP(buf); err == nil {
		t.Fatalf("client received unsolicited datagram: %q", buf[:n])
	}
	if recorder.count("s2c") != 0 {
		t.Fatalf("unsolicited datagram recorded as s2c")
	}
}

// learnRelayUpstreamAddr sends one datagram to a throwaway observer and
// returns the source address it saw, which is the relay's upstream socket.
func learnRelayUpstreamAddr(t *testing.T, clientUDP *net.UDPConn, relayAddr *net.UDPAddr) *net.UDPAddr {
	t.Helper()
	observer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("observer listen: %v", err)
	}
	t.Cleanup(func() { _ = observer.Close() })
	observerAddr := observer.LocalAddr().(*net.UDPAddr)
	if _, err := clientUDP.WriteToUDP(buildClientDatagram(observerAddr, []byte("who")), relayAddr); err != nil {
		t.Fatalf("observer write: %v", err)
	}
	_ = observer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	_, from, err := observer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("observer read: %v", err)
	}
	return from
}

func TestHandleUDPAssociate_EnforcesDatagramCap(t *testing.T) {
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)
	recorder := &datagramRecorder{}
	cfg := baseConfig(recorder)
	cfg.MaxDatagrams = 2
	control, clientUDP, relayAddr, finished := startAssociation(t, cfg)

	for i := 0; i < 3; i++ {
		if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("x")), relayAddr); err != nil {
			t.Fatalf("client write: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("association did not close after datagram cap")
	}
	_ = control.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := control.Read(make([]byte, 1)); err == nil {
		t.Fatal("control conn still open after cap")
	}
	if len(received) != 2 {
		t.Fatalf("upstream received %d datagrams, want 2", len(received))
	}
}

func TestHandleUDPAssociate_DropsMalformedHeadersAtRelay(t *testing.T) {
	upstream, received := startFakeUpstream(t, false)
	upstreamAddr := upstream.LocalAddr().(*net.UDPAddr)
	recorder := &datagramRecorder{}
	_, clientUDP, relayAddr, _ := startAssociation(t, baseConfig(recorder))

	valid := buildClientDatagram(upstreamAddr, []byte("bad"))
	fragmented := append([]byte(nil), valid...)
	fragmented[2] = 0x01
	ipv6 := append([]byte{0, 0, 0, 0x04}, net.IPv6loopback...)
	ipv6 = binary.BigEndian.AppendUint16(ipv6, uint16(upstreamAddr.Port))
	ipv6 = append(ipv6, []byte("bad")...)

	for name, packet := range map[string][]byte{"frag": fragmented, "ipv6": ipv6} {
		if _, err := clientUDP.WriteToUDP(packet, relayAddr); err != nil {
			t.Fatalf("%s write: %v", name, err)
		}
		select {
		case got := <-received:
			t.Fatalf("%s datagram reached upstream: %q", name, got)
		case <-time.After(500 * time.Millisecond):
		}
	}
	if recorder.count("c2s") != 0 {
		t.Fatalf("malformed datagrams recorded as c2s")
	}

	// A well-formed datagram still flows: the drops were selective.
	if _, err := clientUDP.WriteToUDP(buildClientDatagram(upstreamAddr, []byte("good")), relayAddr); err != nil {
		t.Fatalf("good write: %v", err)
	}
	select {
	case got := <-received:
		if string(got) != "good" {
			t.Fatalf("upstream got %q, want good", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay not live after dropping malformed datagrams")
	}
}
