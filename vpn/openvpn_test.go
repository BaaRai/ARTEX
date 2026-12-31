package vpn

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/vpnconf"
)

func parseOVPN(t *testing.T, text string) *vpnconf.Config {
	t.Helper()
	cfg, err := vpnconf.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestReplaceRemotes(t *testing.T) {
	addrs := map[string][]netip.Addr{
		"vpn.example.com": {netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8::1")},
	}
	cfg := parseOVPN(t, `client
dev tun
remote vpn.example.com
remote vpn.example.com 443 tcp
remote gone.example.com 443 tcp
remote 198.51.100.4 1195 udp6
remote vpn.example.com 1196 udp6
remote vpn.example.com
proto udp4
port 1300
<ca>
remote inside.example.com 1 tcp
</ca>
`)
	text, servers, err := replaceRemotes(cfg.OpenVPN, addrs)
	if err != nil {
		t.Fatal(err)
	}
	const want = `client
dev tun
proto udp4
port 1300
<ca>
remote inside.example.com 1 tcp
</ca>
remote 203.0.113.1 1300 udp4
remote 203.0.113.1 443 tcp
remote 2001:db8::1 443 tcp
remote 2001:db8::1 1196 udp6
`
	if text != want {
		t.Errorf("text:\n%s\nwant:\n%s", text, want)
	}
	wantServers := []endpoint{
		{"udp", netip.MustParseAddrPort("203.0.113.1:1300")},
		{"tcp", netip.MustParseAddrPort("203.0.113.1:443")},
		{"tcp", netip.MustParseAddrPort("[2001:db8::1]:443")},
		{"udp", netip.MustParseAddrPort("[2001:db8::1]:1196")},
	}
	if !slices.Equal(servers, wantServers) {
		t.Errorf("servers = %v", servers)
	}

	cfg = parseOVPN(t, "client\nremote gone.example.com\n")
	if _, _, err := replaceRemotes(cfg.OpenVPN, addrs); err != faultServerName {
		t.Errorf("no server found: %v", err)
	}
}

func TestReplaceRemotesDefaults(t *testing.T) {
	text, servers, err := replaceRemotes("client\nremote 203.0.113.1\n", nil)
	if err != nil || text != "client\nremote 203.0.113.1 1194 udp\n" || len(servers) != 1 {
		t.Errorf("%q, %v, %v", text, servers, err)
	}
}

func TestOpenVPNArgs(t *testing.T) {
	args := strings.Join(openvpnArgs("/run/d", "/run/c", "/run/m", 2, 6), " ")
	for _, want := range []string{
		"--config /run/c --dev tun0 ", "--script-security 0", "--route-noexec", "--ifconfig-noexec",
		"--management /run/m unix --management-client", "--management-query-passwords", "--management-hold", "--tmp-dir /run/d",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("%q is missing in %s", want, args)
		}
	}
	if !strings.HasPrefix(args, "--config") {
		t.Error("the file would override the arguments")
	}
	if strings.Contains(args, "dns-updown") {
		t.Error("2.6 does not know --dns-updown")
	}
	if args := strings.Join(openvpnArgs("d", "c", "m", 2, 7), " "); !strings.Contains(args, "--dns-updown disable") {
		t.Errorf("2.7: %s", args)
	}
}

func TestParseOpenVPNVersion(t *testing.T) {
	for out, want := range map[string][2]int{
		"OpenVPN 2.6.3 x86_64-pc-linux-gnu [SSL (OpenSSL)]": {2, 6},
		"OpenVPN 2.7_beta1 x86_64":                          {2, 7},
		"OpenVPN 3.0.0":                                     {3, 0},
	} {
		if major, minor, ok := parseOpenVPNVersion(out); !ok || [2]int{major, minor} != want {
			t.Errorf("%q: %d.%d %v", out, major, minor, ok)
		}
	}
	for _, out := range []string{"", "sh: openvpn: not found", "OpenVPN x"} {
		if _, _, ok := parseOpenVPNVersion(out); ok {
			t.Errorf("%q was accepted", out)
		}
	}
}

func TestOpenVPNOptions(t *testing.T) {
	var o ovpnOptions
	for _, line := range []string{
		"redirect-gateway def1 bypass-dhcp",
		"ifconfig 10.8.0.6 255.255.255.0",
		"ifconfig-ipv6 fd00::1000/64 fd00::1",
		"route 192.168.5.7 255.255.255.0",
		"route 192.168.9.1",
		"route 10.50.0.0 255.255.0.0 vpn_gateway 10",
		"route 10.51.0.0 255.255.0.0 10.8.0.1",
		"route 203.0.113.0 255.255.255.0 net_gateway",
		"route 203.0.114.0 255.255.255.0 remote_host",
		"route internal.example 255.255.255.0",
		"route 10.52.0.0 255.0.255.0",
		"route-ipv6 fd01::/48",
		"route-ipv6 fd02::/48 net_gateway",
		"dhcp-option DNS 10.8.0.1",
		"dhcp-option DOMAIN corp.example",
		"dhcp-option DNS6 fd00::1",
		"dns server 0 address 10.8.0.53:53 [fd00::53]:53 10.8.0.54:853",
		"tun-mtu 1400",
		"tun-mtu 1",
		"ping 10",
		"",
	} {
		o.apply(line)
	}
	wantRoutes := prefixes("0.0.0.0/0", "10.8.0.0/24", "fd00::/64", "192.168.5.0/24", "192.168.9.1/32", "10.50.0.0/16", "10.51.0.0/16", "fd01::/48")
	if !slices.Equal(o.routes, wantRoutes) {
		t.Errorf("routes = %v\nwant     %v", o.routes, wantRoutes)
	}
	if o.skippedRoutes != 5 {
		t.Errorf("skipped %d routes, want 5", o.skippedRoutes)
	}
	var dns, addrs []string
	for _, ip := range o.dns {
		dns = append(dns, ip.String())
	}
	for _, ip := range o.addrs {
		addrs = append(addrs, ip.String())
	}
	if got := strings.Join(dns, " "); got != "10.8.0.1 fd00::1 10.8.0.53 fd00::53" {
		t.Errorf("DNS = %s", got)
	}
	if got := strings.Join(addrs, " "); got != "10.8.0.6 fd00::1000" {
		t.Errorf("addresses = %s", got)
	}
	if o.mtu != 1400 {
		t.Errorf("MTU = %d", o.mtu)
	}

	var p2p ovpnOptions
	p2p.apply("ifconfig 10.8.0.6 10.8.0.5")
	p2p.apply("redirect-gateway ipv6 !ipv4")
	if !slices.Equal(p2p.routes, prefixes("10.8.0.5/32", "::/0")) {
		t.Errorf("point to point routes = %v", p2p.routes)
	}
}

func newOVPNClient(t *testing.T) *ovpnClient {
	return &ovpnClient{
		cfg:  parseOVPN(t, ovpnFile+"route 192.168.7.0 255.255.255.0\ndhcp-option DNS 9.9.9.9\n"),
		user: "alice", pass: `p"a\ss`, releases: 2,
	}
}

func TestManagementSession(t *testing.T) {
	c := newOVPNClient(t)
	step := func(line string, send ...string) ovpnStep {
		t.Helper()
		got := c.handle(line)
		if !slices.Equal(got.send, send) || got.fault != nil {
			t.Fatalf("%s: %+v, want %q", line, got, send)
		}
		return got
	}
	step(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")
	step(">HOLD:Waiting for hold release:0", "hold release")
	step("SUCCESS: hold release succeeded")
	step(">STATE:1700000000,CONNECTING,,,,,,")
	step(">PASSWORD:Need 'Auth' username/password", `username "Auth" "alice"`, `password "Auth" "p\"a\\ss"`)
	step(">STATE:1700000000,RECONNECTING,server_poll,,,,,")
	step(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,route 1.2.3.0 255.255.255.0'")
	step(">HOLD:Waiting for hold release:1", "hold release") // forgets the options of the first server
	step(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,push-continuation 2'")
	step(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,peer-id 0,push-continuation 1'")
	got := step(">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.6,203.0.113.9,1194,,")
	if got.up == nil {
		t.Fatal("not connected")
	}
	if got.up.server.String() != "203.0.113.9:1194" || got.up.options.mtu != 1500 {
		t.Errorf("server %s, MTU %d", got.up.server, got.up.options.mtu)
	}
	if want := prefixes("192.168.7.0/24", "0.0.0.0/0", "10.8.0.0/24"); !slices.Equal(got.up.options.routes, want) {
		t.Errorf("routes = %v, want %v", got.up.options.routes, want)
	}
	// Those of the file are not reported as pushed.
	if len(got.up.options.dns) != 1 || got.up.options.dns[0].String() != "10.8.0.1" {
		t.Errorf("DNS = %v", got.up.options.dns)
	}
	if lost := c.handle(">STATE:1700000099,RECONNECTING,ping-restart,,,,,"); lost.fault != faultLost {
		t.Errorf("after the loss: %+v", lost)
	}
	if held := c.handle(">HOLD:Waiting for hold release:1"); held.fault != faultLost || held.send != nil {
		t.Errorf("a lost connection was released: %+v", held)
	}
}

func TestManagementFaults(t *testing.T) {
	tests := map[string]*Fault{
		">PASSWORD:Verification Failed: 'Auth'":                                      faultLogin,
		">PASSWORD:Verification Failed: 'Auth' ['bad login']":                        faultLogin,
		">PASSWORD:Verification Failed: 'Auth' ['TEMP[backoff 42]: busy']":           faultConnect,
		">PASSWORD:Verification Failed: 'Auth' ['SESSION: expired']":                 faultConnect,
		">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:abc:YWxpY2U=:Enter code']": faultOneTimeCode,
		">PASSWORD:Need 'Auth' username/password SC:1,Enter code":                    faultOneTimeCode,
		">PASSWORD:Need 'Private Key' password":                                      faultEncryptedKey,
		">PASSWORD:Need 'HTTP Proxy' username/password":                              faultConnect,
		">STATE:1700000000,EXITING,tls-error,,,,,":                                   faultConnect,
		">FATAL:Cannot open TUN/TAP dev":                                             faultConnect,
		// Connected without an address.
		">STATE:1700000001,CONNECTED,SUCCESS,,203.0.113.9,1194,,": faultConnect,
	}
	for line, want := range tests {
		if got := newOVPNClient(t).handle(line); got.fault != want || got.send != nil {
			t.Errorf("%s: %+v, want %q", line, got, want.Text)
		}
	}
	// Once connected the login has been accepted. A server that has restarted
	// refuses the session token with the same message as a wrong login.
	for _, reason := range []string{"", " ['bad login']", " ['SESSION: expired']", " ['CRV1:R,E:abc:YWxpY2U=:Enter code']"} {
		c := newOVPNClient(t)
		c.connected = true
		if got := c.handle(">PASSWORD:Verification Failed: 'Auth'" + reason); got.fault != faultLost {
			t.Errorf("connected, refused with %q: %+v", reason, got)
		}
	}
	c := newOVPNClient(t)
	c.releases = 0
	if got := c.handle(">HOLD:Waiting for hold release:0"); got.fault != faultNoAnswer {
		t.Errorf("no server left: %+v", got)
	}
	c = newOVPNClient(t)
	c.user = ""
	if got := c.handle(">PASSWORD:Need 'Auth' username/password"); got.fault != faultNeedsLogin {
		t.Errorf("no user name: %+v", got)
	}
}

func TestManagementLogsOnlyHarmlessLines(t *testing.T) {
	c := newOVPNClient(t)
	for _, line := range []string{
		">PASSWORD:Auth-Token:SECRET",
		">LOG:1700000000,D,MANAGEMENT: CMD 'username \"Auth\" \"SECRET\"'",
		">LOG:1700000000,,AUTH: Received control message: AUTH_FAILED,CRV1:R,E:x:SECRET:Enter code",
		">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,auth-token SECRET'",
		">LOG:1700000000,W,Options error: Unrecognized option SECRET",
		">LOG:1700000000",
		">ECHO:SECRET",
		"SECRET",
	} {
		if got := c.handle(line); got.log != "" {
			t.Errorf("%s was logged as %q", line, got.log)
		}
	}
	if got := c.handle(">LOG:1700000000,N,TLS Error: TLS handshake failed, giving up"); got.log != "TLS Error: TLS handshake failed, giving up" {
		t.Errorf("log = %q", got.log)
	}
}
