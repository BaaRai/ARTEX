// Package vpnapi is what the panel, the runner and the artex-vpn container
// share: the control API types and client, the environment names, and the
// resolver that looks names up through the tunnel.
//
// The VPN exists to hide the user's real address, so nothing here falls back to
// a direct route or to the local DNS resolver.
package vpnapi

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

const (
	// EnvToken names the shared secret, at least 32 characters (CheckToken).
	EnvToken = "ARTEX_VPN_TOKEN"
	// EnvControlURL names the control API URL; default http://artex-vpn:8790.
	EnvControlURL = "ARTEX_VPN_CONTROL_URL"
	// EnvSocksAddr names the SOCKS5 address; default artex-vpn:1080.
	EnvSocksAddr = "ARTEX_VPN_SOCKS_ADDR"
	// SocksUser is the SOCKS5 user name; the password is the token.
	SocksUser = "artex"
	// DNSHost is the name whose port 53, reached by SOCKS CONNECT, is the DNS relay.
	DNSHost = "dns.artex-vpn.internal"
)

const (
	minTokenChars = 32
	// SOCKS5 password authentication carries at most 255 bytes.
	maxTokenBytes = 255
)

// CheckToken reports whether token can be used as the shared secret. The error
// never contains the token.
func CheckToken(token string) error {
	if len([]rune(token)) < minTokenChars {
		return errors.New("vpn token must be at least 32 characters")
	}
	if len(token) > maxTokenBytes {
		return errors.New("vpn token must be at most 255 bytes")
	}
	if strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("vpn token must not contain whitespace or control characters")
	}
	return nil
}

// State is the state of the tunnel.
type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateReconnecting State = "reconnecting"
	StateError        State = "error"
)

// ConnectRequest is the body of POST /v1/connect.
type ConnectRequest struct {
	ProfileID int64        `json:"profile_id"`
	Config    string       `json:"config"`
	Username  string       `json:"username,omitempty"`
	Password  string       `json:"password,omitempty"`
	DNS       []netip.Addr `json:"dns,omitempty"`
}

// Status is the answer of GET /v1/status.
type Status struct {
	Instance  string       `json:"instance"` // random per container start
	State     State        `json:"state"`
	ProfileID int64        `json:"profile_id,omitempty"`
	Since     *time.Time   `json:"since,omitempty"` // when connected
	TunnelIPs []netip.Addr `json:"tunnel_ips,omitempty"`
	Server    string       `json:"server,omitempty"`
	DNS       []netip.Addr `json:"dns,omitempty"`
	RxBytes   uint64       `json:"rx_bytes"`
	TxBytes   uint64       `json:"tx_bytes"`
	Error     string       `json:"error,omitempty"` // fixed texts only
	Log       []LogLine    `json:"log,omitempty"`   // last 200, secrets removed
}

// LogLine is one line of the tunnel log.
type LogLine struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}
