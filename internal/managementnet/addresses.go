// Package managementnet identifies the shared address space commonly used for
// management overlays. It does not infer tailnet membership or subnet routes.
package managementnet

import (
	"net/netip"
	"slices"
)

var prefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	netip.MustParsePrefix("64:ff9b::6440:0/106"), // NAT64 of 100.64.0.0/10
	netip.MustParsePrefix("2002:6440::/26"),      // 6to4 of 100.64.0.0/10
}

// Prefixes returns an independent copy for runner network policies.
func Prefixes() []netip.Prefix { return slices.Clone(prefixes) }

// Contains also covers IPv4-mapped IPv6 and the standard NAT64/6to4 forms.
func Contains(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// metadataAddrs is the canonical list of cloud metadata destinations a workload
// reads its instance credentials from. It is shared so that every guard refuses
// the same set: only the CGNAT one is inside the overlay space above, the rest
// are addresses a guard would otherwise treat as ordinary or link-local, so a
// transport that keeps its own copy drifts.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"), // CGNAT metadata (Alibaba Cloud)
	netip.MustParseAddr("168.63.129.16"),   // Azure WireServer
	netip.MustParseAddr("169.254.169.254"), // IMDS on link-local
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	netip.MustParseAddr("fd00:ec2::23"),    // ECS task metadata / EKS Pod Identity over IPv6
	netip.MustParseAddr("fd20:ce::254"),    // GCP workload metadata server over IPv6
}

// MetadataEndpoints returns an independent copy of the canonical list, for a
// guard that has to enumerate it (a test that keeps two transports in parity,
// for example).
func MetadataEndpoints() []netip.Addr { return slices.Clone(metadataAddrs) }

// IsMetadata identifies a cloud metadata endpoint, including the standard
// embedded forms of the IPv4 ones. An integration exception must not permit it,
// and a caller that allows local or private targets must still consult this.
func IsMetadata(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	if addr.Is6() {
		b := addr.As16()
		if netip.MustParsePrefix("64:ff9b::/96").Contains(addr) {
			addr = netip.AddrFrom4([4]byte(b[12:]))
		} else if b[0] == 0x20 && b[1] == 0x02 {
			addr = netip.AddrFrom4([4]byte(b[2:6]))
		}
	}
	return slices.Contains(metadataAddrs, addr)
}
