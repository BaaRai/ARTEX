package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/Autumn-27/artex/sandbox"
)

const sysDescrOID = ".1.3.6.1.2.1.1.1.0"

// countingListener counts accepted connections; each SOCKS5 UDP association
// holds exactly one TCP control connection.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func startRelay(t *testing.T, bounds sandbox.UDPRelayConfig) (string, *countingListener) {
	t.Helper()
	policy, err := sandbox.NewEgressPolicy("snmp-test", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)
	proxy.UDPEnabled = true
	proxy.UDPBounds = bounds
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener := &countingListener{Listener: inner}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = inner.Close() })
	go func() { _ = proxy.ServeSOCKS5(ctx, listener) }()
	return inner.Addr().String(), listener
}

// ---- minimal BER encoder for the fake agent's responses ----

func berLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	return []byte{0x81, byte(length)}
}

func tlv(tag byte, content []byte) []byte {
	out := append([]byte{tag}, berLength(len(content))...)
	return append(out, content...)
}

func berInt(value int) []byte {
	encoded := []byte{byte(value)}
	for v := value >> 8; v != 0; v >>= 8 {
		encoded = append([]byte{byte(v)}, encoded...)
	}
	if encoded[0]&0x80 != 0 {
		encoded = append([]byte{0}, encoded...)
	}
	return tlv(0x02, encoded)
}

func parseOID(oid string) []int {
	var arcs []int
	for _, part := range strings.Split(strings.TrimPrefix(oid, "."), ".") {
		arc, _ := strconv.Atoi(part)
		arcs = append(arcs, arc)
	}
	return arcs
}

func berOID(oid string) []byte {
	arcs := parseOID(oid)
	encoded := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, arc := range arcs[2:] {
		chunk := []byte{byte(arc & 0x7f)}
		for v := arc >> 7; v != 0; v >>= 7 {
			chunk = append([]byte{byte(v&0x7f) | 0x80}, chunk...)
		}
		encoded = append(encoded, chunk...)
	}
	return tlv(0x06, encoded)
}

func oidLess(left, right string) bool {
	a, b := parseOID(left), parseOID(right)
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

type agentEntry struct {
	oid   string
	value string
}

func agentTable() []agentEntry {
	table := []agentEntry{{sysDescrOID, "Fake Router OS 1.0"}}
	for i := 2; i <= 9; i++ {
		table = append(table, agentEntry{fmt.Sprintf(".1.3.6.1.2.1.1.%d.0", i), fmt.Sprintf("value-%d", i)})
	}
	return table
}

// startFakeAgent runs a minimal SNMP v1/v2c agent on loopback UDP. It decodes
// requests with gosnmp and answers GET and GETNEXT from a fixed table.
func startFakeAgent(t *testing.T) (host string, port int) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("agent listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	table := agentTable()
	go func() {
		buf := make([]byte, 65535)
		decoder := &gosnmp.GoSNMP{}
		for {
			n, from, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			request, decodeErr := decoder.SnmpDecodePacket(buf[:n])
			if decodeErr != nil || len(request.Variables) == 0 {
				continue
			}
			asked := request.Variables[0].Name
			if request.PDUType == gosnmp.SetRequest {
				newValue := ""
				switch v := request.Variables[0].Value.(type) {
				case []byte:
					newValue = string(v)
				case string:
					newValue = v
				}
				if newValue == "__emptyresp__" {
					pdu := tlv(0xa2, concat(berInt(int(request.RequestID)), berInt(0), berInt(0), tlv(0x30, nil)))
					message := tlv(0x30, concat(berInt(int(request.Version)), tlv(0x04, []byte(request.Community)), pdu))
					_, _ = conn.WriteToUDP(message, from)
					continue
				}
				updated := false
				for i := range table {
					if table[i].oid == asked {
						table[i].value = newValue
						updated = true
						break
					}
				}
				if !updated {
					table = append(table, agentEntry{asked, newValue})
				}
				varbind := tlv(0x30, append(berOID(asked), tlv(0x04, []byte(newValue))...))
				pdu := tlv(0xa2, concat(berInt(int(request.RequestID)), berInt(0), berInt(0), tlv(0x30, varbind)))
				message := tlv(0x30, concat(berInt(int(request.Version)), tlv(0x04, []byte(request.Community)), pdu))
				_, _ = conn.WriteToUDP(message, from)
				continue
			}
			var found *agentEntry
			for i := range table {
				if request.PDUType == gosnmp.GetRequest && table[i].oid == asked {
					found = &table[i]
					break
				}
				if request.PDUType == gosnmp.GetNextRequest && oidLess(asked, table[i].oid) {
					found = &table[i]
					break
				}
			}
			var varbind, status []byte
			status = berInt(0)
			switch {
			case found != nil:
				varbind = tlv(0x30, append(berOID(found.oid), tlv(0x04, []byte(found.value))...))
			case request.Version == gosnmp.Version1:
				status = berInt(2) // noSuchName
				varbind = tlv(0x30, append(berOID(asked), tlv(0x05, nil)...))
			default:
				varbind = tlv(0x30, append(berOID(asked), tlv(0x82, nil)...)) // endOfMibView
			}
			pdu := tlv(0xa2, concat(berInt(int(request.RequestID)), status, berInt(0), tlv(0x30, varbind)))
			message := tlv(0x30, concat(berInt(int(request.Version)), tlv(0x04, []byte(request.Community)), pdu))
			_, _ = conn.WriteToUDP(message, from)
		}
	}()
	addr := conn.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}

// TestGosnmpPin_SendsOverSwappedConnNotTarget guards the newClient PIN against a
// gosnmp upgrade. newClient seeds gosnmp with Connect(), then replaces snmp.Conn
// with the scope-gated SOCKS5 UDP relay conn. The security invariant is that
// gosnmp (v1.47.0, Transport "udp") sends every request over that swapped Conn
// and never re-dials Target mid-operation -- a re-dial would bypass the relay
// and the egress scope gate, leaking SNMP straight to the host. Here Target is
// an unroutable black hole and the swapped Conn points at a local fake agent, so
// a correct response can only have travelled over the swapped Conn. If a future
// gosnmp re-dials Target, the Get times out and this test fails loudly. All of
// Get/Walk/Set share this send path, so guarding Get guards the invariant.
func TestGosnmpPin_SendsOverSwappedConnNotTarget(t *testing.T) {
	host, port := startFakeAgent(t)

	// Stand-in for the relay conn: a UDP socket connected straight to the fake
	// agent. The real newClient swaps in socks5udp.Dial's conn here instead.
	relayStandin, err := net.Dial("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial fake agent: %v", err)
	}
	t.Cleanup(func() { _ = relayStandin.Close() })

	// RFC 5737 TEST-NET-1: unroutable. If gosnmp ever sends here, the Get times out.
	const blackholeTarget = "192.0.2.1"

	snmp := &gosnmp.GoSNMP{
		Target:    placeholderAddress,
		Port:      uint16(port),
		Community: "public",
		Version:   gosnmp.Version2c,
		Transport: "udp",
		Timeout:   2 * time.Second,
		Retries:   0,
		MaxOids:   gosnmp.MaxOids,
		Context:   context.Background(),
	}
	if err := snmp.Connect(); err != nil {
		t.Fatalf("seed Connect: %v", err)
	}
	_ = snmp.Conn.Close()
	snmp.Conn = relayStandin
	snmp.Target = blackholeTarget

	packet, err := snmp.Get([]string{sysDescrOID})
	if err != nil {
		t.Fatalf("Get over swapped conn failed -- gosnmp may be re-dialing Target instead of using snmp.Conn: %v", err)
	}
	if len(packet.Variables) != 1 {
		t.Fatalf("want 1 varbind, got %d", len(packet.Variables))
	}
	value, ok := packet.Variables[0].Value.([]byte)
	if !ok || string(value) != "Fake Router OS 1.0" {
		t.Fatalf("response did not come from the swapped conn's agent: %#v", packet.Variables[0].Value)
	}
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func runCLI(t *testing.T, proxy string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := func(key string) string {
		if key == "ALL_PROXY" {
			return "socks5h://" + proxy
		}
		return ""
	}
	code := run(append([]string{"artex-snmp"}, args...), env, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestSNMP_GetSysDescr(t *testing.T) {
	proxy, _ := startRelay(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	host, port := startFakeAgent(t)

	for _, version := range []string{"2c", "1"} {
		code, stdout, stderr := runCLI(t, proxy, "get", "-v", version, "-c", "public", "-p", strconv.Itoa(port), host, "1.3.6.1.2.1.1.1.0")
		if code != 0 {
			t.Fatalf("v%s exit %d, stderr: %s", version, code, stderr)
		}
		if !strings.Contains(stdout, "STRING: Fake Router OS 1.0") || !strings.Contains(stdout, "1.3.6.1.2.1.1.1.0") {
			t.Fatalf("v%s unexpected output: %q", version, stdout)
		}
	}
}

func TestSNMP_WalkCompletesPastCap(t *testing.T) {
	proxy, listener := startRelay(t, sandbox.UDPRelayConfig{MaxDatagrams: 4, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	host, port := startFakeAgent(t)

	code, stdout, stderr := runCLI(t, proxy, "walk", "-v", "2c", "-c", "public", "-p", strconv.Itoa(port), host, "1.3.6.1.2.1.1")
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	for _, entry := range agentTable() {
		if !strings.Contains(stdout, strings.TrimPrefix(entry.oid, ".")+" = STRING: "+entry.value) {
			t.Errorf("walk output missing %s=%s\n%s", entry.oid, entry.value, stdout)
		}
	}
	if got := listener.accepted.Load(); got < 2 {
		t.Fatalf("expected at least 2 associations (re-association), got %d", got)
	}
}

func TestSNMP_UnsupportedVersionRejected(t *testing.T) {
	code, _, stderr := runCLI(t, "127.0.0.1:1", "get", "-v", "3", "-c", "public", "127.0.0.1", "1.3.6.1.2.1.1.1.0")
	if code == 0 {
		t.Fatal("expected non-zero exit for -v 3")
	}
	if !strings.Contains(stderr, "unsupported SNMP version") {
		t.Fatalf("stderr does not explain the error: %q", stderr)
	}
}

func TestBuildSetPDU(t *testing.T) {
	sysLocationOID := ".1.3.6.1.2.1.1.6.0"
	cases := []struct {
		name      string
		typeCode  string
		value     string
		wantType  gosnmp.Asn1BER
		wantValue any
		wantErr   bool
	}{
		{"string", "s", "ARTEX-write-test", gosnmp.OctetString, []byte("ARTEX-write-test"), false},
		{"integer", "i", "42", gosnmp.Integer, int(42), false},
		{"unsigned", "u", "4000000000", gosnmp.Gauge32, uint32(4000000000), false},
		{"timeticks", "t", "12345", gosnmp.TimeTicks, uint32(12345), false},
		{"hex", "x", "41 42", gosnmp.OctetString, []byte{0x41, 0x42}, false},
		{"ipaddress", "a", "192.0.2.10", gosnmp.IPAddress, "192.0.2.10", false},
		{"oid", "o", "1.3.6.1.2.1.1.1.0", gosnmp.ObjectIdentifier, ".1.3.6.1.2.1.1.1.0", false},
		{"unknown type", "q", "x", 0, nil, true},
		{"bad integer", "i", "notnum", 0, nil, true},
		{"bad unsigned", "u", "-1", 0, nil, true},
		{"integer overflow", "i", "9999999999", 0, nil, true},
		{"bad hex", "x", "zz", 0, nil, true},
		{"bad ip", "a", "not.an.ip", 0, nil, true},
		{"bad oid", "o", "1.3.bad", 0, nil, true},
		{"empty oid", "o", "", 0, nil, true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			pdu, err := buildSetPDU(sysLocationOID, testCase.typeCode, testCase.value)
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("expected error for type %q value %q, got none", testCase.typeCode, testCase.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if pdu.Name != sysLocationOID {
				t.Errorf("pdu.Name = %q, want %q", pdu.Name, sysLocationOID)
			}
			if pdu.Type != testCase.wantType {
				t.Errorf("pdu.Type = %v, want %v", pdu.Type, testCase.wantType)
			}
			if gotBytes, ok := testCase.wantValue.([]byte); ok {
				if !bytes.Equal(pdu.Value.([]byte), gotBytes) {
					t.Errorf("pdu.Value = %v, want %v", pdu.Value, gotBytes)
				}
				return
			}
			if pdu.Value != testCase.wantValue {
				t.Errorf("pdu.Value = %v (%T), want %v (%T)", pdu.Value, pdu.Value, testCase.wantValue, testCase.wantValue)
			}
		})
	}
}

func TestSNMP_SetRoundTrip(t *testing.T) {
	proxy, _ := startRelay(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	host, port := startFakeAgent(t)
	sysLocationOID := "1.3.6.1.2.1.1.6.0"

	code, stdout, stderr := runCLI(t, proxy, "set", "-v", "2c", "-c", "private", "-p", strconv.Itoa(port), host, sysLocationOID, "s", "ARTEX-write-test")
	if code != 0 {
		t.Fatalf("set exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "ARTEX-write-test") {
		t.Fatalf("set response did not echo the written value: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, proxy, "get", "-v", "2c", "-c", "private", "-p", strconv.Itoa(port), host, sysLocationOID)
	if code != 0 {
		t.Fatalf("get-after-set exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "STRING: ARTEX-write-test") {
		t.Fatalf("write did not persist; get returned: %q", stdout)
	}
}

func TestSNMP_SetEmptyResponseStillConfirms(t *testing.T) {
	proxy, _ := startRelay(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	host, port := startFakeAgent(t)
	sysLocationOID := "1.3.6.1.2.1.1.6.0"

	code, stdout, stderr := runCLI(t, proxy, "set", "-v", "2c", "-c", "private", "-p", strconv.Itoa(port), host, sysLocationOID, "s", "__emptyresp__")
	if code != 0 {
		t.Fatalf("set exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "STRING: __emptyresp__") {
		t.Fatalf("empty-varbind NoError response produced no confirmation line: %q", stdout)
	}
}

func TestSNMP_SetRejectsBadType(t *testing.T) {
	code, _, stderr := runCLI(t, "127.0.0.1:1", "set", "-v", "2c", "-c", "private", "127.0.0.1", "1.3.6.1.2.1.1.6.0", "q", "value")
	if code == 0 {
		t.Fatal("expected non-zero exit for an unsupported SET type")
	}
	if !strings.Contains(stderr, "unsupported type") {
		t.Fatalf("stderr does not explain the error: %q", stderr)
	}
}

func TestSNMP_SetRequiresValueAndType(t *testing.T) {
	code, _, stderr := runCLI(t, "127.0.0.1:1", "set", "-v", "2c", "-c", "private", "127.0.0.1", "1.3.6.1.2.1.1.6.0")
	if code != exitUsage {
		t.Fatalf("expected usage exit %d for set without type/value, got %d (stderr: %s)", exitUsage, code, stderr)
	}
}

// The worker image builds this binary and puts it on the PATH as snmpget,
// snmpwalk and snmpset, which is how it picks the command from its own name.
func TestWorkerImageInstallsSNMPTools(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile.worker"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(raw)
	for _, want := range []string{
		"COPY cmd/artex-snmp/ ./cmd/artex-snmp/",
		"-o /out/artex-snmp ./cmd/artex-snmp",
		"COPY --from=wrap-build /out/artex-snmp /usr/local/bin/artex-snmp",
		"ln -s artex-snmp /usr/local/bin/snmpget",
		"ln -s artex-snmp /usr/local/bin/snmpwalk",
		"ln -s artex-snmp /usr/local/bin/snmpset",
	} {
		if !strings.Contains(df, want) {
			t.Fatalf("Dockerfile.worker lacks %q", want)
		}
	}
}
