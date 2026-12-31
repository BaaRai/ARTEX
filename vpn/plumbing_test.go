package vpn

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/vpnconf"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestNftRulesetWithoutServer(t *testing.T) {
	const want = `table inet artex_vpn
delete table inet artex_vpn
table inet artex_vpn {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "tun0" accept
		meta l4proto tcp ct direction reply ct state established accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "tun0" ct state established,related accept
		iifname "tun0" drop
	}
}
`
	if got := nftRuleset(nil, nil); got != want {
		t.Errorf("ruleset:\n%s\nwant:\n%s", got, want)
	}
}

func TestNftRulesetAllowsOnlyTheServers(t *testing.T) {
	v4 := endpoint{"udp", netip.MustParseAddrPort("203.0.113.9:51820")}
	v6 := endpoint{"tcp", netip.MustParseAddrPort("[2001:db8::9]:443")}
	base, got := nftRuleset(nil, nil), nftRuleset([]endpoint{v4, v6, v4}, nil)
	var added []string
	for line := range strings.Lines(got) {
		if !strings.Contains(base, line) {
			added = append(added, strings.TrimSpace(line))
		}
	}
	want := []string{
		"ip daddr 203.0.113.9 udp dport 51820 accept",
		"ip6 daddr 2001:db8::9 tcp dport 443 accept",
	}
	if !slices.Equal(added, want) {
		t.Errorf("added rules = %q, want %q", added, want)
	}
	if strings.Index(got, want[0]) > strings.Index(got, "chain forward") {
		t.Error("the rules are not in the output chain")
	}
}

func TestResolveServer(t *testing.T) {
	var asked []string
	lookup := func(answer ...string) lookupFunc {
		return func(_ context.Context, network, host string) ([]netip.Addr, error) {
			asked = append(asked, network+" "+host)
			if len(answer) == 0 {
				return nil, errors.New("lookup secret.example: no such host")
			}
			var ips []netip.Addr
			for _, a := range answer {
				ips = append(ips, netip.MustParseAddr(a))
			}
			return ips, nil
		}
	}
	got := resolveServer(t.Context(), lookup("2001:db8::1", "::ffff:203.0.113.1", "127.0.0.1", "203.0.113.1", "203.0.113.2"), "vpn.example.com")
	want := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("2001:db8::1")}
	if !slices.Equal(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
	if !slices.Equal(asked, []string{"ip vpn.example.com."}) {
		t.Errorf("asked %q", asked)
	}
	for _, l := range []lookupFunc{lookup(), lookup("0.0.0.0", "::1")} {
		if got := resolveServer(t.Context(), l, "vpn.example.com"); len(got) != 0 {
			t.Errorf("addresses = %v, want none", got)
		}
	}
}

func TestPlanRoutes(t *testing.T) {
	local := prefixes("172.18.0.3/16", "2001:db8:1::3/64")
	want := prefixes("0.0.0.0/0", "10.1.2.3/8", "10.0.0.0/8", "172.16.0.0/12", "172.18.0.0/16", "172.18.5.0/24", "172.18.0.1/32", "2001:db8:1::5/128", "::/0")
	got, skipped := planRoutes(want, local)
	if !slices.Equal(got, prefixes("0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "172.18.0.0/16", "::/0")) || skipped != 3 {
		t.Errorf("routes = %v, skipped %d", got, skipped)
	}
}

func TestIPCommands(t *testing.T) {
	n := network{
		addrs:  []netip.Addr{netip.MustParseAddr("10.2.0.2"), netip.MustParseAddr("fd00::2")},
		routes: prefixes("0.0.0.0/0", "10.0.0.0/8", "::/0"),
		mtu:    1420,
	}
	v4, v6 := ipCommands(n)
	const want4 = `link set dev tun0 mtu 1420 up
address add 10.2.0.2/32 dev tun0
route add 0.0.0.0/0 dev tun0 metric 5000
route add 10.0.0.0/8 dev tun0 metric 5000
`
	const want6 = `address add fd00::2/128 dev tun0
route add ::/0 dev tun0 metric 5000
`
	if v4 != want4 || v6 != want6 {
		t.Errorf("commands:\n%s---\n%s", v4, v6)
	}
	n.drop6()
	if v4, v6 := ipCommands(n); v4 != want4 || v6 != "" || n.has6() {
		t.Errorf("without IPv6:\n%s---\n%s", v4, v6)
	}
	// Routes of a family without an address are left out.
	n.routes = prefixes("::/0")
	if _, v6 := ipCommands(n); v6 != "" {
		t.Errorf("IPv6 route without an address: %s", v6)
	}
}

func TestServerRoute(t *testing.T) {
	const viaGateway = `[{"dst":"203.0.113.9","gateway":"172.18.0.1","dev":"eth0","prefsrc":"172.18.0.3","flags":[],"uid":0,"cache":[]}]`
	const onLink = `[{"dst":"fd00::9","dev":"eth0","prefsrc":"fd00::3"}]`
	via, err := parseRouteGet([]byte(viaGateway))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(pinArgs("replace", netip.MustParseAddr("203.0.113.9"), via), " ")
	if got != "route replace 203.0.113.9/32 via 172.18.0.1 dev eth0" {
		t.Errorf("args = %s", got)
	}
	if via, err = parseRouteGet([]byte(onLink)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(pinArgs("del", netip.MustParseAddr("fd00::9"), via), " "); got != "route del fd00::9/128 dev eth0" {
		t.Errorf("args = %s", got)
	}
	for _, bad := range []string{"", "[]", "[{}]", `[{"dev":"eth0","gateway":"x"}]`} {
		if _, err := parseRouteGet([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestWireGuardUAPI(t *testing.T) {
	cfg, err := vpnconf.Parse([]byte(wgFile("") + "PersistentKeepalive = 60\n[Peer]\nPublicKey = " + testPublicKey + "\nAllowedIPs = 10.1.2.3/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	servers := map[string]netip.AddrPort{"203.0.113.9:51820": netip.MustParseAddrPort("203.0.113.9:51820")}
	got, err := wireguardUAPI(cfg.WG, servers)
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) string { return hex.EncodeToString([]byte(strings.Repeat(s, 32))) }
	want := "private_key=" + key("k") + "\nreplace_peers=true\n" +
		"public_key=" + key("p") + "\npreshared_key=" + key("s") +
		"\nendpoint=203.0.113.9:51820\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n" +
		"public_key=" + key("p") + "\nreplace_allowed_ips=true\nallowed_ip=10.0.0.0/8\n"
	if got != want {
		t.Errorf("configuration:\n%s\nwant:\n%s", got, want)
	}
	if _, err := wireguardUAPI(cfg.WG, nil); err == nil {
		t.Error("an unresolved endpoint was accepted")
	}
	n := wireguardNetwork(cfg.WG)
	if n.mtu != 1420 || len(n.addrs) != 1 || len(n.routes) != 3 {
		t.Errorf("network = %+v", n)
	}
}

func TestNewestHandshake(t *testing.T) {
	const uapi = "private_key=00\npublic_key=11\nlast_handshake_time_sec=100\nlast_handshake_time_nsec=5\n" +
		"public_key=22\nlast_handshake_time_sec=300\npublic_key=33\nlast_handshake_time_sec=0\n"
	if got := newestHandshake(uapi); !got.Equal(time.Unix(300, 0)) {
		t.Errorf("handshake = %v", got)
	}
	if got := newestHandshake("public_key=11\nlast_handshake_time_sec=0\n"); !got.IsZero() {
		t.Errorf("no handshake = %v", got)
	}
}

func TestNftRulesetForDNS(t *testing.T) {
	base := nftRuleset(nil, nil)
	if strings.Contains(base, "dport 53") {
		t.Error("DNS is let out without the rule")
	}
	tests := map[string]struct {
		rule dnsRule
		want string
	}{
		"any server": {dnsRule{}, "\t\tmeta l4proto { tcp, udp } th dport 53 accept\n"},
		"known servers": {
			dnsRule{servers: []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8::53")}},
			"\t\tip daddr 192.168.1.1 meta l4proto { tcp, udp } th dport 53 accept\n" +
				"\t\tip6 daddr 2001:db8::53 meta l4proto { tcp, udp } th dport 53 accept\n",
		},
	}
	for name, tt := range tests {
		// The rest of the rules is the same, and the rule is in the output chain.
		want := strings.Replace(base, "\t}\n\tchain forward", tt.want+"\t}\n\tchain forward", 1)
		if got := nftRuleset(nil, &tt.rule); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

// A flow that a removed rule had let out must not live on by its conntrack
// entry: the output chain takes only TCP packets in the reply direction by state.
func TestNftOutputTrustsNoStateOfOwnFlows(t *testing.T) {
	for _, rules := range []string{nftRuleset(nil, nil), nftRuleset(nil, &dnsRule{})} {
		output, _, _ := strings.Cut(rules, "chain forward")
		var stateful []string
		for line := range strings.Lines(output) {
			if strings.Contains(line, "ct ") {
				stateful = append(stateful, strings.TrimSpace(line))
			}
		}
		if !slices.Equal(stateful, []string{"meta l4proto tcp ct direction reply ct state established accept"}) {
			t.Errorf("rules by connection state: %q", stateful)
		}
	}
}

func TestUpstreamDNS(t *testing.T) {
	for conf, want := range map[string]string{
		"nameserver 192.168.1.1\nsearch lan\nnameserver 2001:db8::53\n": "[192.168.1.1 2001:db8::53]",
		"nameserver 127.0.0.11\n# ExtServers: [192.168.65.7]\n":         "[]",
		"nameserver 192.168.1.1\nnameserver 127.0.0.1\n":                "[]",
		"nameserver x\n": "[]",
		"":               "[]",
	} {
		if got := fmt.Sprint(upstreamDNS(conf)); got != want {
			t.Errorf("%q: %s, want %s", conf, got, want)
		}
	}
}
