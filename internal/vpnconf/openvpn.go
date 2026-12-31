package vpnconf

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	defaultOpenVPNPort = "1194"
	// OpenVPN reads a file through a 256 byte buffer and treats what does not
	// fit as the next line, so no emitted line may be longer than this.
	maxOpenVPNLine = 254
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

var (
	ovpnAllowed = wordSet(`client dev dev-type proto remote remote-random remote-cert-tls verify-x509-name
		resolv-retry nobind persist-key persist-tun cipher data-ciphers data-ciphers-fallback ncp-ciphers
		auth auth-nocache auth-user-pass comp-lzo compress allow-compression key-direction tls-client
		tls-version-min tls-cipher tls-ciphersuites reneg-sec keepalive ping ping-restart tun-mtu mssfix
		fragment sndbuf rcvbuf explicit-exit-notify connect-retry connect-timeout server-poll-timeout pull
		float route route-ipv6 redirect-gateway dhcp-option port ping-timer-rem tun-mtu-extra replay-window
		inactive hand-window tran-window auth-retry fast-io`)
	// ovpnIgnored directives are dropped from the sanitized text.
	ovpnIgnored = wordSet(`verb mute block-outside-dns register-dns user group setenv mute-replay-warnings`)
	ovpnBlocks  = wordSet(`ca cert key tls-auth tls-crypt tls-crypt-v2`)
	// ovpnForbidden only lets errors name common rejected directives. Other
	// unknown text is not named: it may be a misplaced secret.
	ovpnForbidden = wordSet(`up down plugin script-security management config iproute route-up
		route-pre-down ipchange tls-verify auth-user-pass-verify client-connect client-disconnect
		learn-address log log-append status writepid daemon cd chroot askpass pkcs12 dh secret
		http-proxy socks-proxy dev-node setenv-safe push-peer-info`)

	// ovpnFlags take no argument.
	ovpnFlags = wordSet(`client remote-random nobind persist-key persist-tun auth-nocache tls-client pull
		float ping-timer-rem fast-io`)
	// ovpnNumbers holds the numeric options.
	ovpnNumbers = map[string]numberArgs{
		"tun-mtu": {1, 1, nil}, "tun-mtu-extra": {1, 1, nil}, "replay-window": {1, 2, nil},
		"inactive": {1, 2, nil}, "hand-window": {1, 1, nil}, "tran-window": {1, 1, nil},
		"reneg-sec": {1, 2, nil}, "keepalive": {2, 2, nil}, "ping": {1, 1, nil},
		"ping-restart": {1, 1, nil}, "sndbuf": {1, 1, nil}, "rcvbuf": {1, 1, nil},
		"explicit-exit-notify": {0, 1, nil}, "connect-retry": {1, 2, nil},
		"connect-timeout": {1, 1, nil}, "server-poll-timeout": {1, 1, nil},
		"mssfix": {0, 1, []string{"mtu", "fixed"}}, "fragment": {1, 1, []string{"mtu"}},
	}
	ovpnProtocols = wordSet(`udp udp4 udp6 tcp tcp4 tcp6 tcp-client tcp4-client tcp6-client`)

	tunDevice = regexp.MustCompile(`^tun[A-Za-z0-9_-]{0,12}$`)
)

// numberArgs describes a directive that takes min to max numbers, optionally
// followed by one of the trailing words.
type numberArgs struct {
	min, max int
	trailing []string
}

func (spec numberArgs) match(args []string) bool {
	if len(args) > spec.min && slices.Contains(spec.trailing, args[len(args)-1]) {
		args = args[:len(args)-1]
	}
	if len(args) < spec.min || len(args) > spec.max {
		return false
	}
	return !slices.ContainsFunc(args, func(a string) bool { return !isNumber(a) })
}

func isNumber(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// noCipher reports whether a colon separated cipher list names "none", which
// would leave the tunnel unencrypted.
func noCipher(list string) bool {
	return slices.ContainsFunc(strings.Split(list, ":"), func(c string) bool {
		return strings.EqualFold(strings.TrimPrefix(c, "?"), "none")
	})
}

// ovpnState collects what can only be settled once the whole file is read.
type ovpnState struct {
	port         string      // of the port directive
	remotes      [][2]string // host and port; the port may be empty
	keyDirection string      // of an explicit key-direction
	// direction and directionLine are from "tls-auth [inline] N".
	direction     string
	directionLine int
	markers       []ovpnMarker
}

// ovpnMarker is a "name [inline]" line, which needs the block of that name.
type ovpnMarker struct {
	line int
	name string
}

// inlineMarker records a "[inline]" line that stands for an inline block. It
// reports false if args are not such a marker.
func (st *ovpnState) inlineMarker(n int, name string, args []string) (reason string, ok bool) {
	// The direction of tls-auth is optional: key-direction can give it.
	direction := name == "tls-auth" && len(args) == 2
	if len(args) != 1 && !direction || args[0] != "[inline]" {
		return "", false
	}
	if direction {
		if args[1] != "0" && args[1] != "1" {
			return "", false
		}
		if st.direction != "" && st.direction != args[1] {
			return "conflicts with key-direction", true
		}
		st.direction, st.directionLine = args[1], n
	}
	st.markers = append(st.markers, ovpnMarker{n, name})
	return "", true
}

func parseOpenVPN(lines []string) (*Config, error) {
	cfg := &Config{Kind: KindOpenVPN}
	var out strings.Builder
	found := map[string]bool{}
	blocks := map[string]bool{}
	block, blockStart := "", 0
	var st ovpnState

	for i, line := range lines {
		n := i + 1
		trimmed := strings.Trim(line, " \t")

		if block != "" {
			closing := "</" + block + ">"
			switch {
			// Written without its padding, which could exceed the line cap.
			case trimmed == closing:
				out.WriteString(closing + "\n")
				block = ""
				continue
			// OpenVPN ends a block at any line that starts with the closing
			// tag, so a longer such line must not be treated as content.
			case strings.HasPrefix(trimmed, "<"):
				return nil, invalidLine(n, block, "unexpected tag inside the block")
			case len(line) > maxOpenVPNLine:
				return nil, invalidLine(n, block, "line is too long")
			}
			out.WriteString(line + "\n")
			continue
		}

		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		if trimmed[0] == '<' {
			name := strings.TrimSuffix(trimmed[1:], ">")
			if !ovpnBlocks[name] || trimmed != "<"+name+">" {
				return nil, invalidLine(n, "block", "unknown block")
			}
			if blocks[name] {
				return nil, invalidLine(n, name, "repeated block")
			}
			blocks[name] = true
			block, blockStart = name, n
			out.WriteString(trimmed + "\n")
			continue
		}

		name, rest := trimmed, ""
		if at := strings.IndexAny(trimmed, " \t"); at >= 0 {
			name, rest = trimmed[:at], trimmed[at:]
		}
		switch {
		case ovpnIgnored[name]:
			continue
		case ovpnBlocks[name]:
			args, _ := ovpnArgs(rest)
			reason, ok := st.inlineMarker(n, name, args)
			if !ok {
				reason = "embed it in the file"
			}
			if reason != "" {
				return nil, invalidLine(n, name, reason)
			}
			continue
		case ovpnForbidden[name]:
			return nil, invalidLine(n, name, "not allowed")
		case !ovpnAllowed[name]:
			return nil, invalidLine(n, "directive", "unknown directive")
		}
		args, ok := ovpnArgs(rest)
		if !ok {
			return nil, invalidLine(n, name, "unsupported quoting or character")
		}
		if reason := checkOpenVPN(cfg, &st, name, args); reason != "" {
			return nil, invalidLine(n, name, reason)
		}
		found[name] = true

		emitted := name
		for _, a := range args {
			if a == "" || strings.ContainsAny(a, " \t'") || a[0] == '#' || a[0] == ';' {
				a = `"` + a + `"`
			}
			emitted += " " + a
			if len(emitted) > maxOpenVPNLine {
				return nil, invalidLine(n, name, "line is too long")
			}
		}
		out.WriteString(emitted + "\n")
	}

	if block != "" {
		return nil, invalidLine(blockStart, block, "block is not closed")
	}
	for _, m := range st.markers {
		if !blocks[m.name] {
			return nil, invalidLine(m.line, m.name, "the inline block is missing")
		}
	}
	if st.direction != "" {
		switch st.keyDirection {
		case "":
			out.WriteString("key-direction " + st.direction + "\n")
		case st.direction:
		default:
			return nil, invalidLine(st.directionLine, "tls-auth", "conflicts with key-direction")
		}
	}
	if st.port == "" {
		st.port = defaultOpenVPNPort
	}
	for _, r := range st.remotes {
		host, port := r[0], r[1]
		if port == "" {
			port = st.port
		}
		// Both parts were validated on their own lines.
		endpoint, _ := joinEndpoint(host, port)
		cfg.Endpoints = append(cfg.Endpoints, endpoint)
	}

	switch {
	case !found["client"] && !(found["tls-client"] && found["pull"]):
		return nil, invalid("client is missing")
	case len(cfg.Endpoints) == 0:
		return nil, invalid("remote is missing")
	}
	cfg.OpenVPN = out.String()
	return cfg, nil
}

// ovpnArgs splits the arguments of a directive. It accepts a strict subset of
// OpenVPN's syntax: plain words and whole quoted words, without backslashes,
// so that both read the same arguments. A comment ends the line.
func ovpnArgs(s string) ([]string, bool) {
	var args []string
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" || s[0] == '#' || s[0] == ';' {
			return args, true
		}
		var arg string
		if quote := s[0]; quote == '"' || quote == '\'' {
			end := strings.IndexByte(s[1:], quote)
			if end < 0 {
				return nil, false
			}
			arg, s = s[1:1+end], s[end+2:]
			if (s != "" && s[0] != ' ' && s[0] != '\t') || strings.ContainsAny(arg, `"\`) {
				return nil, false
			}
		} else {
			end := strings.IndexAny(s, " \t")
			if end < 0 {
				end = len(s)
			}
			arg, s = s[:end], s[end:]
			if strings.ContainsAny(arg, `"'\`) {
				return nil, false
			}
		}
		if strings.ContainsFunc(arg, func(r rune) bool { return r > 0x7e }) {
			return nil, false
		}
		args = append(args, arg)
	}
}

// checkOpenVPN validates the arguments of an allowed directive and records
// what the UI needs from it. It returns why the line is rejected, or "".
func checkOpenVPN(cfg *Config, st *ovpnState, name string, args []string) string {
	if ovpnFlags[name] {
		if len(args) != 0 {
			return "takes no argument"
		}
		return ""
	}
	if spec, ok := ovpnNumbers[name]; ok {
		if !spec.match(args) {
			return "invalid value"
		}
		return ""
	}
	switch name {
	case "proto":
		if len(args) != 1 || !ovpnProtocols[args[0]] {
			return "invalid value"
		}
	case "resolv-retry":
		if len(args) != 1 || (args[0] != "infinite" && !isNumber(args[0])) {
			return "invalid value"
		}
	case "auth-retry":
		// "interact" would wait for input that nobody can give.
		if len(args) != 1 || (args[0] != "none" && args[0] != "nointeract") {
			return "invalid value"
		}
	case "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers":
		if len(args) != 1 {
			return "invalid value"
		}
		if noCipher(args[0]) {
			return "an unencrypted tunnel is not allowed"
		}
	case "auth":
		// "none" is accepted: AEAD ciphers authenticate the data themselves.
		if len(args) != 1 {
			return "invalid value"
		}
	case "dev":
		if len(args) != 1 || !tunDevice.MatchString(args[0]) {
			return "only tun devices are supported"
		}
	case "dev-type":
		if !slices.Equal(args, []string{"tun"}) {
			return "only tun devices are supported"
		}
	case "auth-user-pass":
		if len(args) != 0 {
			return "embed it in the file"
		}
		cfg.NeedsLogin = true
	case "remote":
		if len(args) < 1 || len(args) > 3 {
			return "invalid value"
		}
		port := ""
		if len(args) > 1 {
			port = args[1]
		}
		if len(args) > 2 && !ovpnProtocols[args[2]] {
			return "invalid value"
		}
		checked := port
		if len(args) == 1 {
			checked = defaultOpenVPNPort
		}
		if _, ok := joinEndpoint(args[0], checked); !ok {
			return "invalid value"
		}
		st.remotes = append(st.remotes, [2]string{args[0], port})
	case "port":
		if len(args) != 1 {
			return "invalid value"
		}
		if _, ok := joinEndpoint("localhost", args[0]); !ok {
			return "invalid value"
		}
		st.port = args[0]
	case "key-direction":
		if len(args) != 1 || (args[0] != "0" && args[0] != "1") {
			return "invalid value"
		}
		st.keyDirection = args[0]
	case "dhcp-option":
		if len(args) > 0 && (strings.EqualFold(args[0], "DNS") || strings.EqualFold(args[0], "DNS6")) {
			if len(args) != 2 {
				return "invalid value"
			}
			ip, err := netip.ParseAddr(args[1])
			if err != nil || ip.Zone() != "" {
				return "invalid value"
			}
			cfg.DNS = append(cfg.DNS, ip)
		}
	}
	return ""
}
