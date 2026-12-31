package vpn

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/vpnconf"
)

const (
	wgDefaultMTU = 1420
	// wgKeepalive is also the longest interval used. The tunnel counts as
	// connected while its last handshake is recent, and an idle tunnel makes new
	// handshakes only if something is sent.
	wgKeepalive = 25
	// wgHandshakeAge is how long after a handshake a tunnel counts as connected.
	wgHandshakeAge = 180 * time.Second
	// wgFirstHandshake is how long the first handshake may take.
	wgFirstHandshake = 15 * time.Second
)

// wireguardUAPI returns the configuration of the device in the format of
// IpcSet. servers maps the Endpoint of a peer to its address. The text holds
// the private key.
func wireguardUAPI(wg *vpnconf.WireGuard, servers map[string]netip.AddrPort) (string, error) {
	var out strings.Builder
	key := func(name, value string) error {
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(raw) != 32 {
			return errors.New("invalid WireGuard key")
		}
		fmt.Fprintf(&out, "%s=%s\n", name, hex.EncodeToString(raw))
		return nil
	}
	if err := key("private_key", wg.PrivateKey); err != nil {
		return "", err
	}
	out.WriteString("replace_peers=true\n")
	for _, p := range wg.Peers {
		if err := key("public_key", p.PublicKey); err != nil {
			return "", err
		}
		if p.PresharedKey != "" {
			if err := key("preshared_key", p.PresharedKey); err != nil {
				return "", err
			}
		}
		if p.Endpoint != "" {
			server, ok := servers[p.Endpoint]
			if !ok {
				return "", errors.New("unresolved WireGuard endpoint")
			}
			keepalive := p.Keepalive
			if keepalive <= 0 || keepalive > wgKeepalive {
				keepalive = wgKeepalive
			}
			fmt.Fprintf(&out, "endpoint=%s\npersistent_keepalive_interval=%d\n", server, keepalive)
		}
		out.WriteString("replace_allowed_ips=true\n")
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&out, "allowed_ip=%s\n", ip.Masked())
		}
	}
	return out.String(), nil
}

// newestHandshake returns the time of the last handshake with any peer from the
// output of IpcGet, or the zero time.
func newestHandshake(uapi string) time.Time {
	var newest int64
	for line := range strings.Lines(uapi) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "last_handshake_time_sec="); ok {
			if sec, err := strconv.ParseInt(value, 10, 64); err == nil {
				newest = max(newest, sec)
			}
		}
	}
	if newest == 0 {
		return time.Time{}
	}
	return time.Unix(newest, 0)
}

func wireguardNetwork(wg *vpnconf.WireGuard) network {
	n := network{mtu: wg.MTU}
	if n.mtu == 0 {
		n.mtu = wgDefaultMTU
	}
	for _, p := range wg.Addresses {
		n.addrs = append(n.addrs, p.Addr().Unmap())
	}
	for _, p := range wg.Peers {
		n.routes = append(n.routes, p.AllowedIPs...)
	}
	return n
}
