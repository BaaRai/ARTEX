package vpnconf

import (
	"encoding/base64"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const defaultKeepalive = 25

type wgSection int

const (
	wgNone wgSection = iota
	wgInterface
	wgPeer
)

type wgKey struct {
	name    string
	section wgSection // wgNone: forbidden everywhere
	list    bool      // may be repeated
}

// wgKeys holds the known keys, by lower case name. Keys outside it are
// rejected without being named: the text may be a misplaced secret.
var wgKeys = map[string]wgKey{
	"privatekey":          {"PrivateKey", wgInterface, false},
	"address":             {"Address", wgInterface, true},
	"dns":                 {"DNS", wgInterface, true},
	"mtu":                 {"MTU", wgInterface, false},
	"listenport":          {"ListenPort", wgInterface, true},
	"table":               {"Table", wgInterface, true},
	"fwmark":              {"FwMark", wgInterface, true},
	"publickey":           {"PublicKey", wgPeer, false},
	"presharedkey":        {"PresharedKey", wgPeer, false},
	"endpoint":            {"Endpoint", wgPeer, false},
	"allowedips":          {"AllowedIPs", wgPeer, true},
	"persistentkeepalive": {"PersistentKeepalive", wgPeer, false},
	"preup":               {"PreUp", wgNone, false},
	"postup":              {"PostUp", wgNone, false},
	"predown":             {"PreDown", wgNone, false},
	"postdown":            {"PostDown", wgNone, false},
	"saveconfig":          {"SaveConfig", wgNone, false},
}

func parseWireGuard(lines []string) (*Config, error) {
	wg := &WireGuard{}
	cfg := &Config{Kind: KindWireGuard, WG: wg}
	section := wgNone
	hasInterface := false
	var seen map[string]bool // keys of the current section
	for i, line := range lines {
		n := i + 1
		line, _, _ = strings.Cut(line, "#")
		line = strings.Trim(line, " \t")
		if line == "" || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			switch strings.ToLower(line) {
			case "[interface]":
				if hasInterface {
					return nil, invalidLine(n, "[Interface]", "repeated section")
				}
				hasInterface = true
				section = wgInterface
			case "[peer]":
				section = wgPeer
				wg.Peers = append(wg.Peers, Peer{Keepalive: defaultKeepalive})
			default:
				return nil, invalidLine(n, "section", "unknown section")
			}
			seen = map[string]bool{}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, invalidLine(n, "line", "expected key = value")
		}
		lower := strings.ToLower(strings.Trim(name, " \t"))
		value = strings.Trim(value, " \t")
		key, known := wgKeys[lower]
		switch {
		case !known:
			return nil, invalidLine(n, "key", "unknown key")
		case key.section == wgNone:
			return nil, invalidLine(n, key.name, "commands are not allowed")
		case key.section != section:
			return nil, invalidLine(n, key.name, "wrong section")
		case seen[lower] && !key.list:
			return nil, invalidLine(n, key.name, "repeated key")
		}
		seen[lower] = true

		var peer *Peer
		if section == wgPeer {
			peer = &wg.Peers[len(wg.Peers)-1]
		}
		bad := invalidLine(n, key.name, "invalid value")
		switch lower {
		case "privatekey", "publickey", "presharedkey":
			if !validKey(value) {
				return nil, bad
			}
			switch lower {
			case "privatekey":
				wg.PrivateKey = value
			case "publickey":
				peer.PublicKey = value
			default:
				peer.PresharedKey = value
			}
		case "address", "allowedips":
			for _, item := range splitList(value) {
				prefix, ok := parsePrefix(item)
				if !ok {
					return nil, bad
				}
				if lower == "address" {
					wg.Addresses = append(wg.Addresses, prefix)
				} else {
					peer.AllowedIPs = append(peer.AllowedIPs, prefix)
				}
			}
		case "dns":
			// wg-quick also takes search domains here; only addresses are used.
			for _, item := range splitList(value) {
				ip, err := netip.ParseAddr(item)
				switch {
				case err == nil && ip.Zone() == "":
					cfg.DNS = append(cfg.DNS, ip)
				// A mistyped address is not a search domain.
				case strings.Contains(item, ":") || strings.Trim(item, "0123456789.") == "":
					return nil, bad
				}
			}
		case "mtu":
			mtu, err := strconv.Atoi(value)
			if err != nil || mtu < 576 || mtu > 65535 {
				return nil, bad
			}
			wg.MTU = mtu
		case "persistentkeepalive":
			if strings.EqualFold(value, "off") {
				peer.Keepalive = 0
				continue
			}
			seconds, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return nil, bad
			}
			peer.Keepalive = int(seconds)
		case "endpoint":
			host, port, err := net.SplitHostPort(value)
			if err != nil {
				return nil, bad
			}
			// Brackets are for IPv6 addresses only.
			if strings.HasPrefix(value, "[") {
				if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
					return nil, bad
				}
			}
			endpoint, ok := joinEndpoint(host, port)
			if !ok {
				return nil, bad
			}
			peer.Endpoint = endpoint
			cfg.Endpoints = append(cfg.Endpoints, endpoint)
		}
	}

	switch {
	case wg.PrivateKey == "":
		return nil, invalid("PrivateKey is missing")
	case len(wg.Addresses) == 0:
		return nil, invalid("Address is missing")
	case len(wg.Peers) == 0:
		return nil, invalid("[Peer] is missing")
	case len(cfg.Endpoints) == 0:
		return nil, invalid("Endpoint is missing")
	}
	for _, p := range wg.Peers {
		if p.PublicKey == "" {
			return nil, invalid("a [Peer] has no PublicKey")
		}
		if len(p.AllowedIPs) == 0 {
			return nil, invalid("a [Peer] has no AllowedIPs")
		}
	}
	return cfg, nil
}

// validKey reports whether s is 32 bytes in standard base64.
func validKey(s string) bool {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// splitList splits a comma separated value and drops empty items.
func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// parsePrefix reads a CIDR prefix, or a bare address as a single host.
func parsePrefix(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p, err == nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ip.BitLen()), true
}
