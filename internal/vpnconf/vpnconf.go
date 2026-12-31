// Package vpnconf parses and validates uploaded WireGuard and OpenVPN files.
// It does no I/O. Its output is later run in a privileged container, so it is
// a security boundary: only allowlisted directives are accepted, and nothing
// that runs a command or refers to another file gets through.
package vpnconf

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Kind is the VPN protocol of a configuration.
type Kind string

const (
	KindWireGuard Kind = "wireguard"
	KindOpenVPN   Kind = "openvpn"
)

// MaxConfigBytes is the largest file Parse accepts.
const MaxConfigBytes = 256 << 10

// Config is a validated VPN file. It holds key material, so a handler must
// never return it as is.
type Config struct {
	Kind       Kind
	Endpoints  []string // host:port, shown in the UI
	DNS        []netip.Addr
	NeedsLogin bool       // OpenVPN auth-user-pass
	WG         *WireGuard // nil for OpenVPN
	OpenVPN    string     // sanitized text for the openvpn binary; empty for WireGuard
}

// WireGuard is the content of a WireGuard file.
type WireGuard struct {
	PrivateKey string
	Addresses  []netip.Prefix
	MTU        int // 0: not set
	Peers      []Peer
}

// Peer is one [Peer] section.
type Peer struct {
	PublicKey, PresharedKey, Endpoint string
	AllowedIPs                        []netip.Prefix
	Keepalive                         int
}

// ErrInvalid is wrapped by every error of Parse. The messages name the line
// and the directive, never a value: values may be keys or passwords.
var ErrInvalid = errors.New("invalid VPN file")

func invalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, reason)
}

// invalidLine reports a fault on line n. name must be a constant of this
// package or a known directive, never unchecked text from the file.
func invalidLine(n int, name, reason string) error {
	return fmt.Errorf("%w: line %d: %s: %s", ErrInvalid, n, name, reason)
}

// Parse validates raw and detects its kind by content: a file whose first
// meaningful line is a [section] is WireGuard, anything else OpenVPN.
func Parse(raw []byte) (*Config, error) {
	if len(raw) > MaxConfigBytes {
		return nil, invalid("the file is too large")
	}
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	// A lone CR, NUL or other control character could make the programs that
	// read the file split lines differently than this package does.
	for i, line := range strings.Split(text, "\n") {
		for _, c := range []byte(line) {
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return nil, invalid(fmt.Sprintf("line %d: control character", i+1))
			}
		}
	}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.Trim(line, " \t")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			return parseWireGuard(lines)
		}
		return parseOpenVPN(lines)
	}
	return nil, invalid("the file is empty")
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$`)

// validHost reports whether s is a host name or an IP address without a zone.
func validHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	return hostName.MatchString(s)
}

// joinEndpoint validates host and port and returns them as host:port.
func joinEndpoint(host, port string) (string, bool) {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || !validHost(host) {
		return "", false
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), true
}
