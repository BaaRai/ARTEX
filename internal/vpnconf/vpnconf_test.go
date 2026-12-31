package vpnconf

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const (
	testKeyA = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	testKeyB = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	testKeyC = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
)

const wgSample = `# exported by a provider
[Interface]
PrivateKey = ` + testKeyA + `
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1, corp.example, fd00::1
MTU = 1380
ListenPort = 51820
Table = off
FwMark = 51820

[Peer]
PublicKey = ` + testKeyB + `
PresharedKey = ` + testKeyC + `
Endpoint = vpn.example.com:51820 # primary
AllowedIPs = 0.0.0.0/0, ::/0

[Peer]
PublicKey = ` + testKeyC + `
Endpoint = [2001:db8::1]:51821
AllowedIPs = 10.9.0.0/16
PersistentKeepalive = 15
`

const ovpnSample = `# comment
; another comment
client
dev tun
proto udp
remote vpn.example.com 1195
remote 203.0.113.7
remote 2001:db8::7 443 tcp
verify-x509-name "My Server" name
auth-user-pass
dhcp-option DNS 10.8.0.1
dhcp-option DOMAIN corp.example
verb 3
setenv opt block-outside-dns
block-outside-dns
<ca>
-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----
</ca>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00ff
-----END OpenVPN Static key V1-----
</tls-crypt>
`

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range s {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range s {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

func TestParseWireGuard(t *testing.T) {
	got, err := Parse([]byte(wgSample))
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Kind:      KindWireGuard,
		Endpoints: []string{"vpn.example.com:51820", "[2001:db8::1]:51821"},
		DNS:       addrs("10.2.0.1", "fd00::1"),
		WG: &WireGuard{
			PrivateKey: testKeyA,
			Addresses:  prefixes("10.2.0.2/32", "fd00::2/128"),
			MTU:        1380,
			Peers: []Peer{
				{PublicKey: testKeyB, PresharedKey: testKeyC, Endpoint: "vpn.example.com:51820", AllowedIPs: prefixes("0.0.0.0/0", "::/0"), Keepalive: 25},
				{PublicKey: testKeyC, Endpoint: "[2001:db8::1]:51821", AllowedIPs: prefixes("10.9.0.0/16"), Keepalive: 15},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v %+v, want %+v %+v", got, got.WG, want, want.WG)
	}
}

func TestParseOpenVPNInline(t *testing.T) {
	got, err := Parse([]byte(ovpnSample))
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindOpenVPN || got.WG != nil || !got.NeedsLogin {
		t.Fatalf("got %+v", got)
	}
	if want := []string{"vpn.example.com:1195", "203.0.113.7:1194", "[2001:db8::7]:443"}; !reflect.DeepEqual(got.Endpoints, want) {
		t.Fatalf("endpoints %v, want %v", got.Endpoints, want)
	}
	if want := addrs("10.8.0.1"); !reflect.DeepEqual(got.DNS, want) {
		t.Fatalf("dns %v, want %v", got.DNS, want)
	}
	want := `client
dev tun
proto udp
remote vpn.example.com 1195
remote 203.0.113.7
remote 2001:db8::7 443 tcp
verify-x509-name "My Server" name
auth-user-pass
dhcp-option DNS 10.8.0.1
dhcp-option DOMAIN corp.example
<ca>
-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----
</ca>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00ff
-----END OpenVPN Static key V1-----
</tls-crypt>
`
	if got.OpenVPN != want {
		t.Fatalf("sanitized text:\n%q\nwant:\n%q", got.OpenVPN, want)
	}
	// The sanitized text must itself be accepted and unchanged.
	again, err := Parse([]byte(got.OpenVPN))
	if err != nil || again.OpenVPN != want {
		t.Fatalf("reparse: %v", err)
	}
}

func TestParseOpenVPNTLSClientPull(t *testing.T) {
	got, err := Parse([]byte("tls-client\npull\nremote h.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.NeedsLogin {
		t.Fatal("NeedsLogin without auth-user-pass")
	}
}

func TestParseRejects(t *testing.T) {
	ovpn := func(line string) string { return "client\nremote h.example\n" + line + "\n" }
	wg := func(iface, peer string) string {
		return "[Interface]\nPrivateKey = " + testKeyA + "\nAddress = 10.0.0.2/32\n" + iface +
			"\n[Peer]\nPublicKey = " + testKeyB + "\nEndpoint = h.example:1\nAllowedIPs = 10.0.0.0/8\n" + peer + "\n"
	}
	if _, err := Parse([]byte(wg("", ""))); err != nil {
		t.Fatalf("base WireGuard: %v", err)
	}
	if _, err := Parse([]byte(ovpn(""))); err != nil {
		t.Fatalf("base OpenVPN: %v", err)
	}
	long := strings.Repeat("A", 300)
	cases := map[string]string{
		"PostUp":                  wg("PostUp = id", ""),
		"PreUp":                   wg("PreUp = id", ""),
		"PreDown":                 wg("PreDown = id", ""),
		"PostDown":                wg("postdown=id", ""),
		"SaveConfig":              wg("SaveConfig = true", ""),
		"unknown wg key":          wg("Foo = 1", ""),
		"peer key in interface":   wg("AllowedIPs = 10.0.0.0/8", ""),
		"interface key in peer":   wg("", "MTU = 1400"),
		"short key":               wg("", "PresharedKey = AAAA"),
		"bad address":             wg("Address = 10.0.0.300", ""),
		"bad endpoint":            wg("", "Endpoint = h.example"),
		"bare ipv6 endpoint":      wg("", "Endpoint = 2001:db8::1:51820"),
		"no address":              "[Interface]\nPrivateKey = " + testKeyA + "\n[Peer]\nPublicKey = " + testKeyB + "\nEndpoint = h:1\n",
		"no peer":                 "[Interface]\nPrivateKey = " + testKeyA + "\nAddress = 10.0.0.2\n",
		"no endpoint":             "[Interface]\nPrivateKey = " + testKeyA + "\nAddress = 10.0.0.2\n[Peer]\nPublicKey = " + testKeyB + "\nAllowedIPs = 10.0.0.0/8\n",
		"unknown section":         wg("", "[Script]"),
		"up":                      ovpn("up /bin/sh"),
		"leading space up":        ovpn("  \tup /bin/sh"),
		"dashes up":               ovpn("--up /bin/sh"),
		"quoted up":               ovpn(`"up" /bin/sh`),
		"escaped up":              ovpn(`u\p /bin/sh`),
		"bare CR":                 ovpn("verb 3\rup /bin/sh"),
		"vertical tab":            ovpn("verb 3\vup /bin/sh"),
		"NUL":                     ovpn("ping 1\x00"),
		"plugin":                  ovpn("plugin x.so"),
		"script-security":         ovpn("script-security 2"),
		"management":              ovpn("management 0.0.0.0 1"),
		"config":                  ovpn("config other.ovpn"),
		"iproute":                 ovpn("iproute /bin/sh"),
		"ca file":                 ovpn("ca ca.crt"),
		"cert file":               ovpn("cert c.crt"),
		"key file":                ovpn("key c.key"),
		"tls-auth file":           ovpn("tls-auth ta.key 1"),
		"tls-crypt file":          ovpn("tls-crypt ta.key"),
		"auth-user-pass file":     ovpn("auth-user-pass pw.txt"),
		"dev tap":                 ovpn("dev tap"),
		"dev path":                ovpn("dev tun/../x"),
		"dev-type tap":            ovpn("dev-type tap"),
		"connection block":        ovpn("<connection>\nremote h\n</connection>"),
		"unterminated block":      ovpn("<ca>\nQUJD"),
		"duplicate block":         ovpn("<ca>\nQUJD\n</ca>\n<ca>\nQUJD\n</ca>"),
		"stray close tag":         ovpn("</ca>"),
		"close tag with tail":     ovpn("<ca>\n</ca> x\nup /bin/sh\n</ca>"),
		"nested block":            ovpn("<ca>\n<key>\n</ca>"),
		"long block line":         ovpn("<ca>\n" + long + "\n</ca>"),
		"long directive":          ovpn("cipher " + long),
		"long quoted directive":   ovpn(`verify-x509-name "` + long + `"`),
		"unclosed quote":          ovpn(`verify-x509-name "abc`),
		"quote inside word":       ovpn(`verify-x509-name a"b`),
		"non-ascii argument":      ovpn("cipher a\u00a0b"),
		"bad remote port":         ovpn("remote h 70000"),
		"bad remote host":         ovpn("remote h/x 1"),
		"bad dns":                 ovpn("dhcp-option DNS nope"),
		"no client":               "remote h.example\n",
		"tls-client without pull": "tls-client\nremote h.example\n",
		"no remote":               "client\n",
		"empty":                   "",
		"comments only":           "# nothing\n",
		"too large":               ovpn("") + strings.Repeat("#\n", MaxConfigBytes/2),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse([]byte(in))
			if !errors.Is(err, ErrInvalid) || cfg != nil {
				t.Fatalf("got %+v, %v; want ErrInvalid", cfg, err)
			}
		})
	}
}

func TestParseTolerantInput(t *testing.T) {
	for _, sample := range []string{wgSample, ovpnSample} {
		want, err := Parse([]byte(sample))
		if err != nil {
			t.Fatal(err)
		}
		for name, in := range map[string]string{
			"CRLF":      strings.ReplaceAll(sample, "\n", "\r\n"),
			"BOM":       "\ufeff" + sample,
			"lowercase": strings.ReplaceAll(sample, "PrivateKey =", "privatekey ="),
		} {
			got, err := Parse([]byte(in))
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: %+v, %v", name, got, err)
			}
		}
	}
}

func TestParseErrorsHideValues(t *testing.T) {
	const secret = "SECRETVALUE"
	for _, in := range []string{
		"[Interface]\nPrivateKey = " + secret + "\n",
		"[Interface]\n" + secret + " = x\n",
		"[Interface]\n" + secret + "\n",
		"[Interface]\nAddress = " + secret + "\n",
		"[" + secret + "]\n",
		"client\n" + secret + "\n",
		"client\n<" + secret + ">\n",
		"client\nremote h " + secret + "\n",
		"client\nauth-user-pass " + secret + "\n",
		"client\ndhcp-option DNS " + secret + "\n",
	} {
		_, err := Parse([]byte(in))
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", in, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks the value: %v", err)
		}
	}
	_, err := Parse([]byte("client\nca ca.crt\n"))
	if want := "invalid VPN file: line 2: ca: embed it in the file"; err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestParseOpenVPNRequotes(t *testing.T) {
	for _, arg := range []string{`"O'Brien"`, `"'x"`, `"#x"`, `""`, `"a b"`} {
		got, err := Parse([]byte("client\nremote h\nverify-x509-name " + arg + "\n"))
		if err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		if want := "client\nremote h\nverify-x509-name " + arg + "\n"; got.OpenVPN != want {
			t.Fatalf("got %q, want %q", got.OpenVPN, want)
		}
	}
}

// providerSample resembles the files commercial providers hand out.
const providerSample = `client
dev tun
proto udp
remote nl1.provider.example
remote 203.0.113.7 443
port 5060
remote-random
resolv-retry infinite
nobind
tun-mtu 1500
tun-mtu-extra 32
mssfix 1450
persist-key
persist-tun
ping 15
ping-restart 0
ping-timer-rem
reneg-sec 0
replay-window 128
inactive 3600
hand-window 30
tran-window 3600
auth-retry nointeract
fast-io
mute-replay-warnings
remote-cert-tls server
auth-user-pass
cipher AES-256-GCM
auth SHA512
ca [inline]
cert [inline]
key [inline]
tls-auth [inline] 1
<ca>
QUJD
</ca>
<cert>
QUJD
</cert>
<key>
QUJD
</key>
<tls-auth>
00ff
</tls-auth>
`

func TestParseOpenVPNProviderFile(t *testing.T) {
	got, err := Parse([]byte(providerSample))
	if err != nil {
		t.Fatal(err)
	}
	// port applies to remotes without their own, wherever it appears.
	if want := []string{"nl1.provider.example:5060", "203.0.113.7:443"}; !reflect.DeepEqual(got.Endpoints, want) {
		t.Fatalf("endpoints %v, want %v", got.Endpoints, want)
	}
	want := providerSample
	for _, dropped := range []string{"mute-replay-warnings\n", "ca [inline]\n", "cert [inline]\n", "key [inline]\n", "tls-auth [inline] 1\n"} {
		want = strings.Replace(want, dropped, "", 1)
	}
	want += "key-direction 1\n"
	if got.OpenVPN != want {
		t.Fatalf("sanitized text:\n%q\nwant:\n%q", got.OpenVPN, want)
	}
	again, err := Parse([]byte(got.OpenVPN))
	if err != nil || again.OpenVPN != want {
		t.Fatalf("reparse: %v", err)
	}
}

func TestParseOpenVPNInlineMarkers(t *testing.T) {
	const head = "client\nremote h\n"
	const auth = "<tls-auth>\n00\n</tls-auth>\n"
	for _, name := range []string{"tls-crypt", "tls-crypt-v2"} {
		block := "<" + name + ">\n00\n</" + name + ">\n"
		got, err := Parse([]byte(head + block + name + " [inline]\n"))
		if err != nil || got.OpenVPN != head+block {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// An equal explicit key-direction is kept once.
	for _, in := range []string{
		head + "key-direction 0\ntls-auth [inline] 0\n" + auth,
		head + "tls-auth [inline] 0\nkey-direction 0\n" + auth,
		head + "tls-auth [inline]\nkey-direction 0\n" + auth,
	} {
		got, err := Parse([]byte(in))
		if err != nil || got.OpenVPN != head+"key-direction 0\n"+auth {
			t.Fatalf("%q: %+v, %v", in, got, err)
		}
	}

	for in, want := range map[string]string{
		head + "key-direction 0\ntls-auth [inline] 1\n" + auth:     "line 4: tls-auth: conflicts with key-direction",
		head + "tls-auth [inline] 1\nkey-direction 0\n" + auth:     "line 3: tls-auth: conflicts with key-direction",
		head + "tls-auth [inline] 1\ntls-auth [inline] 0\n" + auth: "line 4: tls-auth: conflicts with key-direction",
		head + "tls-auth [inline] 1\n":                             "line 3: tls-auth: the inline block is missing",
		head + "ca [inline]\n":                                     "line 3: ca: the inline block is missing",
		head + "cert [inline]\n<ca>\n</ca>\n":                      "line 3: cert: the inline block is missing",
		head + "key [inline]\n":                                    "line 3: key: the inline block is missing",
		head + "tls-crypt [inline]\n":                              "line 3: tls-crypt: the inline block is missing",
		head + "tls-crypt-v2 [inline]\n":                           "line 3: tls-crypt-v2: the inline block is missing",
		head + "tls-auth [inline] 2\n" + auth:                      "line 3: tls-auth: embed it in the file",
		head + "tls-auth [inline]\n":                               "line 3: tls-auth: the inline block is missing",
		head + "tls-auth\n" + auth:                                 "line 3: tls-auth: embed it in the file",
		head + "ca [inline] x\n<ca>\n</ca>\n":                      "line 3: ca: embed it in the file",
		head + "port 0\n":                                          "line 3: port: invalid value",
		head + "port 70000\n":                                      "line 3: port: invalid value",
		head + "port\n":                                            "line 3: port: invalid value",
		head + "pull-filter ignore redirect-gateway\n":             "line 3: directive: unknown directive",
		head + "route-nopull\n":                                    "line 3: directive: unknown directive",
	} {
		_, err := Parse([]byte(in))
		if !errors.Is(err, ErrInvalid) || err.Error() != "invalid VPN file: "+want {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
}

func TestParseOpenVPNPaddedClosingTag(t *testing.T) {
	in := "client\nremote h\n<ca>\nQUJD\n" + strings.Repeat(" ", 252) + "</ca>" + strings.Repeat("\t", 252) + "\nping 1\n"
	got, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if want := "client\nremote h\n<ca>\nQUJD\n</ca>\nping 1\n"; got.OpenVPN != want {
		t.Fatalf("got %q, want %q", got.OpenVPN, want)
	}
	for _, line := range strings.Split(got.OpenVPN, "\n") {
		if len(line) > maxOpenVPNLine {
			t.Fatalf("emitted line of %d bytes", len(line))
		}
	}
}

func TestParseOpenVPNArguments(t *testing.T) {
	const head = "client\nremote h\n"
	for _, line := range []string{
		"proto udp", "proto udp4", "proto udp6", "proto tcp", "proto tcp4", "proto tcp6",
		"proto tcp-client", "proto tcp4-client", "proto tcp6-client", "remote h 1 tcp6-client",
		"key-direction 0", "key-direction 1", "auth-retry none", "auth-retry nointeract",
		"resolv-retry infinite", "resolv-retry 30", "tun-mtu 1500", "replay-window 64 15",
		"inactive 3600 100", "reneg-sec 3600 1800", "keepalive 10 60", "mssfix", "mssfix 1450",
		"mssfix 1450 mtu", "fragment 1300", "fragment 1300 mtu", "explicit-exit-notify",
		"explicit-exit-notify 2", "connect-retry 5 30", "sndbuf 0",
		"cipher AES-256-GCM", "data-ciphers AES-256-GCM:?CHACHA20-POLY1305",
		"data-ciphers-fallback AES-256-CBC", "auth SHA512", "auth none",
	} {
		if _, err := Parse([]byte(head + line + "\n")); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	rejected := []string{
		"proto", "proto udpx", "proto tcp-server", "proto udp x", "proto UDP",
		"remote h 1 udpx", "remote h 1 tcp-server",
		"key-direction", "key-direction 2", "key-direction 0 1",
		"auth-retry", "auth-retry interact", "auth-retry x",
		"resolv-retry", "resolv-retry x", "port x", "tun-mtu", "tun-mtu x", "tun-mtu -1", "tun-mtu 1 2",
		"tun-mtu-extra x", "replay-window x", "inactive", "hand-window x", "tran-window x",
		"reneg-sec x", "keepalive 10", "keepalive 10 x", "ping x", "ping-restart x", "mssfix x",
		"mssfix 1 x", "fragment", "fragment x", "sndbuf x", "rcvbuf x", "explicit-exit-notify x",
		"connect-retry x", "connect-timeout x", "server-poll-timeout x",
		"cipher", "cipher none", "cipher NONE", "auth", "data-ciphers", "data-ciphers none",
		"data-ciphers AES-256-GCM:none", "data-ciphers ?none", "ncp-ciphers none",
		"data-ciphers-fallback none",
	}
	for _, flag := range []string{"client", "remote-random", "nobind", "persist-key", "persist-tun",
		"auth-nocache", "tls-client", "pull", "float", "ping-timer-rem", "fast-io"} {
		if _, err := Parse([]byte(head + flag + "\n")); err != nil {
			t.Errorf("%q: %v", flag, err)
		}
		rejected = append(rejected, flag+" x")
	}
	for _, line := range rejected {
		_, err := Parse([]byte(head + line + "\n"))
		name, _, _ := strings.Cut(line, " ")
		if !errors.Is(err, ErrInvalid) || !strings.HasPrefix(err.Error(), "invalid VPN file: line 3: "+name+": ") {
			t.Errorf("%q: got %v", line, err)
		}
	}
}

func TestParseWireGuardDNSAndAllowedIPs(t *testing.T) {
	const iface = "[Interface]\nPrivateKey = " + testKeyA + "\nAddress = 10.0.0.2\n"
	const peer = "[Peer]\nPublicKey = " + testKeyB + "\nEndpoint = h:1\n"
	const routed = peer + "AllowedIPs = 10.0.0.0/8\n"
	got, err := Parse([]byte(iface + "DNS = corp.example, 1.example, lan\n" + routed))
	if err != nil || got.DNS != nil {
		t.Fatalf("search domains: %+v, %v", got, err)
	}
	for _, in := range []string{
		iface + "DNS = 10.0.0.300\n" + routed,
		iface + "DNS = 10.0.0\n" + routed,
		iface + "DNS = fd00::zz\n" + routed,
		iface + "DNS = fe80::1%eth0\n" + routed,
		iface + peer,
		iface + peer + "AllowedIPs =\n",
		iface + routed + peer,
		iface + peer + routed,
	} {
		if _, err := Parse([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: got %v", in, err)
		}
	}
}
