// Command artex-snmp is an SNMP v1/v2c get/walk tool for the ARTEX sandbox.
// It runs over the task proxy's scope-gated SOCKS5 UDP relay. Invoked as
// snmpget or snmpwalk (via symlink) it behaves like the net-snmp tools; it
// can also be run as "artex-snmp get|walk".
//
// The gosnmp import is confined to this file so the SNMP codec stays in one
// place behind artex-snmp's own boundary.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/Autumn-27/artex/cmd/artex-snmp/internal/socks5udp"
)

const (
	defaultSNMPPort    = 161
	requestTimeout     = 2 * time.Second
	requestRetries     = 2
	operationBudget    = 5 * time.Minute
	dialBudget         = 10 * time.Second
	usageText          = "usage: snmpget|snmpwalk [-v 1|2c] [-c community] [-p port] host oid\n       snmpset [-v 1|2c] [-c community] [-p port] host oid type value\n       artex-snmp get|walk|set [-v 1|2c] [-c community] [-p port] host oid [type value]\n       set types: i (int) u (unsigned) t (timeticks) s (string) x (hex) a (ipaddr) o (oid)"
	exitFailure        = 1
	exitUsage          = 2
	placeholderAddress = "127.0.0.1"
)

func main() {
	os.Exit(run(os.Args, os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usageText)
		return exitUsage
	}
	command := strings.TrimSuffix(filepath.Base(args[0]), ".exe")
	rest := args[1:]
	switch command {
	case "snmpget", "snmpwalk", "snmpset":
		command = strings.TrimPrefix(command, "snmp")
	default:
		if len(rest) == 0 || (rest[0] != "get" && rest[0] != "walk" && rest[0] != "set") {
			fmt.Fprintln(stderr, usageText)
			return exitUsage
		}
		command, rest = rest[0], rest[1:]
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	versionFlag := flags.String("v", "2c", "SNMP version: 1 or 2c")
	community := flags.String("c", "public", "community string")
	port := flags.Int("p", defaultSNMPPort, "agent UDP port")
	if err := flags.Parse(rest); err != nil {
		return exitUsage
	}
	wantArgs := 2
	if command == "set" {
		wantArgs = 4
	}
	if flags.NArg() != wantArgs {
		fmt.Fprintln(stderr, usageText)
		return exitUsage
	}
	host, oid := flags.Arg(0), normalizeOID(flags.Arg(1))

	version, err := parseVersion(*versionFlag)
	if err != nil {
		fmt.Fprintln(stderr, "artex-snmp:", err)
		return exitFailure
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintf(stderr, "artex-snmp: invalid port %d\n", *port)
		return exitFailure
	}
	var setPDU gosnmp.SnmpPDU
	if command == "set" {
		setPDU, err = buildSetPDU(oid, flags.Arg(2), flags.Arg(3))
		if err != nil {
			fmt.Fprintln(stderr, "artex-snmp:", err)
			return exitFailure
		}
	}
	proxy, err := proxyAddr(getenv)
	if err != nil {
		fmt.Fprintln(stderr, "artex-snmp:", err)
		return exitFailure
	}

	ctx, cancel := context.WithTimeout(context.Background(), operationBudget)
	defer cancel()
	snmp, closeConn, err := newClient(ctx, proxy, host, *port, *community, version)
	if err != nil {
		fmt.Fprintln(stderr, "artex-snmp:", err)
		return exitFailure
	}
	defer closeConn()

	switch command {
	case "get":
		err = doGet(snmp, oid, stdout)
	case "set":
		err = doSet(snmp, setPDU, stdout)
	default:
		err = doWalk(snmp, oid, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "artex-snmp:", err)
		return exitFailure
	}
	return 0
}

func parseVersion(raw string) (gosnmp.SnmpVersion, error) {
	switch raw {
	case "1":
		return gosnmp.Version1, nil
	case "2c":
		return gosnmp.Version2c, nil
	default:
		return 0, fmt.Errorf("unsupported SNMP version %q (only 1 and 2c are supported)", raw)
	}
}

func normalizeOID(oid string) string {
	return "." + strings.TrimPrefix(oid, ".")
}

// validateNumericOID rejects a non-numeric OID so an `o`-type SET value fails
// with a clean early error before any dial, consistent with the other type
// letters (gosnmp would otherwise only reject it at marshal time).
func validateNumericOID(oid string) error {
	trimmed := strings.TrimPrefix(oid, ".")
	if trimmed == "" {
		return fmt.Errorf("invalid OID value %q", oid)
	}
	for _, arc := range strings.Split(trimmed, ".") {
		if _, err := strconv.ParseUint(arc, 10, 32); err != nil {
			return fmt.Errorf("invalid OID value %q", oid)
		}
	}
	return nil
}

// newClient builds a gosnmp client whose transport is the SOCKS5 UDP engine.
//
// gosnmp's Connect() both dials Target:Port itself (which would overwrite
// Conn and bypass the relay) and initialises unexported state (request-id
// seed, receive buffer) that requests need. To get that initialisation
// without a direct socket to the target, Connect() is run once against a
// throwaway loopback UDP address (a connected UDP socket sends no packets),
// that socket is closed, and Conn is replaced with the relayed one.
func newClient(ctx context.Context, proxy, host string, port int, community string, version gosnmp.SnmpVersion) (*gosnmp.GoSNMP, func(), error) {
	snmp := &gosnmp.GoSNMP{
		Target:    placeholderAddress,
		Port:      uint16(port),
		Community: community,
		Version:   version,
		Transport: "udp",
		Timeout:   requestTimeout,
		Retries:   requestRetries,
		MaxOids:   gosnmp.MaxOids,
		Context:   ctx,
	}
	// PIN (gosnmp v1.47.0): Connect() is called only because it seeds the
	// unexported rxBuf and request-id state that Get/Walk need. Its own
	// socket is closed immediately and Conn is swapped for the relay conn
	// below. Invariant: with Transport explicitly "udp", gosnmp never
	// re-dials Target mid-operation (netConnect is reached only from
	// Connect() and a TCP-only reconnect path), so every Get/Walk/Set stays
	// on the relay conn, which is the scope-gated path. A re-dial would bypass
	// the relay and the scope gate. RE-VERIFY this on any gosnmp upgrade.
	if err := snmp.Connect(); err != nil {
		return nil, nil, fmt.Errorf("initialise SNMP client: %w", err)
	}
	_ = snmp.Conn.Close()

	dialCtx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	relayed, err := socks5udp.Dial(dialCtx, proxy, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, fmt.Errorf("open UDP relay to %s:%d: %w", host, port, err)
	}
	snmp.Conn = relayed
	snmp.Target = host
	return snmp, func() { _ = relayed.Close() }, nil
}

func doGet(snmp *gosnmp.GoSNMP, oid string, out io.Writer) error {
	packet, err := snmp.Get([]string{oid})
	if err != nil {
		return err
	}
	if packet.Error != gosnmp.NoError {
		return fmt.Errorf("agent error: %s", packet.Error)
	}
	for _, variable := range packet.Variables {
		fmt.Fprintln(out, renderPDU(variable))
	}
	return nil
}

// doWalk uses GETNEXT (Walk), which works for both v1 and v2c.
func doWalk(snmp *gosnmp.GoSNMP, root string, out io.Writer) error {
	count := 0
	err := snmp.Walk(root, func(variable gosnmp.SnmpPDU) error {
		count++
		fmt.Fprintln(out, renderPDU(variable))
		return nil
	})
	if err != nil {
		return err
	}
	if count == 0 {
		fmt.Fprintf(out, "%s = No Such Object available on this agent at this OID\n", root)
	}
	return nil
}

// buildSetPDU maps a net-snmp-style type letter and string value to a gosnmp
// varbind for snmp-set. The Go value type for each ASN.1 type matches what
// gosnmp's marshalVarbind accepts (int for Integer; uint32 for Gauge32/
// TimeTicks; []byte for OctetString; string for IPAddress/ObjectIdentifier).
func buildSetPDU(oid, typeCode, value string) (gosnmp.SnmpPDU, error) {
	pdu := gosnmp.SnmpPDU{Name: oid}
	switch typeCode {
	case "i":
		number, err := strconv.ParseInt(value, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("invalid integer value %q: %w", value, err)
		}
		pdu.Type, pdu.Value = gosnmp.Integer, int(number)
	case "u":
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("invalid unsigned value %q: %w", value, err)
		}
		pdu.Type, pdu.Value = gosnmp.Gauge32, uint32(number)
	case "t":
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("invalid timeticks value %q: %w", value, err)
		}
		pdu.Type, pdu.Value = gosnmp.TimeTicks, uint32(number)
	case "s":
		pdu.Type, pdu.Value = gosnmp.OctetString, []byte(value)
	case "x":
		decoded, err := hex.DecodeString(strings.ReplaceAll(value, " ", ""))
		if err != nil {
			return pdu, fmt.Errorf("invalid hex value %q: %w", value, err)
		}
		pdu.Type, pdu.Value = gosnmp.OctetString, decoded
	case "a":
		if ip := net.ParseIP(value); ip == nil || ip.To4() == nil {
			return pdu, fmt.Errorf("invalid IPv4 address %q", value)
		}
		pdu.Type, pdu.Value = gosnmp.IPAddress, value
	case "o":
		normalized := normalizeOID(value)
		if err := validateNumericOID(normalized); err != nil {
			return pdu, err
		}
		pdu.Type, pdu.Value = gosnmp.ObjectIdentifier, normalized
	default:
		return pdu, fmt.Errorf("unsupported type %q (want i|u|t|s|x|a|o)", typeCode)
	}
	return pdu, nil
}

// doSet issues an SNMP SET for a single varbind and prints the agent's echoed
// value. A write through the task proxy is scope-gated exactly as reads are.
func doSet(snmp *gosnmp.GoSNMP, pdu gosnmp.SnmpPDU, out io.Writer) error {
	packet, err := snmp.Set([]gosnmp.SnmpPDU{pdu})
	if err != nil {
		return err
	}
	if packet.Error != gosnmp.NoError {
		return fmt.Errorf("agent error: %s", packet.Error)
	}
	if len(packet.Variables) == 0 {
		// A NoError response with no varbinds still means the write was
		// accepted; echo the value we set so success is always visible.
		fmt.Fprintln(out, renderPDU(pdu))
		return nil
	}
	for _, variable := range packet.Variables {
		fmt.Fprintln(out, renderPDU(variable))
	}
	return nil
}

func renderPDU(variable gosnmp.SnmpPDU) string {
	return fmt.Sprintf("%s = %s", variable.Name, renderValue(variable))
}

func renderValue(variable gosnmp.SnmpPDU) string {
	switch variable.Type {
	case gosnmp.OctetString:
		if raw, ok := variable.Value.([]byte); ok {
			return "STRING: " + string(raw)
		}
		return fmt.Sprintf("STRING: %v", variable.Value)
	case gosnmp.Integer:
		return fmt.Sprintf("INTEGER: %v", variable.Value)
	case gosnmp.Counter32:
		return fmt.Sprintf("Counter32: %v", variable.Value)
	case gosnmp.Counter64:
		return fmt.Sprintf("Counter64: %v", variable.Value)
	case gosnmp.Gauge32:
		return fmt.Sprintf("Gauge32: %v", variable.Value)
	case gosnmp.TimeTicks:
		return fmt.Sprintf("Timeticks: (%v)", variable.Value)
	case gosnmp.ObjectIdentifier:
		return fmt.Sprintf("OID: %v", variable.Value)
	case gosnmp.IPAddress:
		return fmt.Sprintf("IpAddress: %v", variable.Value)
	case gosnmp.Null:
		return "NULL"
	case gosnmp.NoSuchObject:
		return "No Such Object available on this agent at this OID"
	case gosnmp.NoSuchInstance:
		return "No Such Instance currently exists at this OID"
	case gosnmp.EndOfMibView:
		return "No more variables left in this MIB View"
	default:
		return fmt.Sprintf("%v: %v", variable.Type, variable.Value)
	}
}

// proxyAddr resolves the egress proxy's SOCKS5 address from ALL_PROXY, the
// same way artex-nmap does.
func proxyAddr(getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(getenv("ALL_PROXY"))
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	proxyPort := u.Port()
	if proxyPort == "" {
		proxyPort = "1080"
	}
	return net.JoinHostPort(u.Hostname(), proxyPort), nil
}
