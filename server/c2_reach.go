package server

// Reachability helpers for the C2 listener: the addresses a target can use to
// reach this host (LAN interface IPs, a public IP the operator reports) so
// the panel suggests concrete callback URLs instead of making the operator
// guess one. No outbound call is made: the public hint is an env var
// (ARTEX_C2_PUBLIC_IP) or the Host header the panel was opened with.

import (
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ReachCandidate is one address the panel can suggest for a callback URL.
type ReachCandidate struct {
	IP   string `json:"ip"`
	Kind string `json:"kind"` // lan | public | panel | loopback
	URL  string `json:"url"`  // full callback base, e.g. http://192.168.1.10:8443
}

// hostInterfaceIPs returns the non-loopback IPv4 addresses bound on this host.
func hostInterfaceIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		out = append(out, ip4.String())
	}
	sort.Strings(out)
	return out
}

// reachCandidates builds the suggestion list for a listener: LAN interfaces,
// the ARTEX_C2_PUBLIC_IP hint when set, the browser's Host (the address the
// operator reached the panel on), and loopback (for a tunnel / port forward).
// Each URL is a callback base WITHOUT /api: the implant appends /checkin,
// /result and /files/<id>.<ext> itself.
func reachCandidates(port int, useTLS bool, panelHost string) []ReachCandidate {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	base := func(host string) string {
		return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	}
	var out []ReachCandidate
	seen := map[string]bool{}
	add := func(ip, kind, host string) {
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, ReachCandidate{IP: ip, Kind: kind, URL: base(host)})
	}
	for _, ip := range hostInterfaceIPs() {
		add(ip, "lan", ip)
	}
	if hint := strings.TrimSpace(os.Getenv("ARTEX_C2_PUBLIC_IP")); hint != "" {
		add(hint, "public", hint)
	}
	if panelHost != "" {
		hostOnly := panelHost
		if h, _, err := net.SplitHostPort(panelHost); err == nil {
			hostOnly = h
		}
		if hostOnly != "localhost" && hostOnly != "127.0.0.1" && hostOnly != "::1" {
			add(hostOnly, "panel", hostOnly)
		}
	}
	add("127.0.0.1", "loopback", "127.0.0.1")
	return out
}
