package sandbox

import (
	"slices"
	"testing"
)

func TestProxySpec_SetsUDPEnvWhenEnabled(t *testing.T) {
	base := []string{"ARTEX_TASK_ID=t1", "ARTEX_NEVER_CIDRS=169.254.0.0/16"}
	on := withUDPEnv(slices.Clone(base), true)
	if !slices.Contains(on, "ARTEX_SOCKS_UDP_ENABLED=1") {
		t.Fatalf("enabled env missing ARTEX_SOCKS_UDP_ENABLED=1: %v", on)
	}
	off := withUDPEnv(slices.Clone(base), false)
	if !slices.Equal(off, base) {
		t.Fatalf("disabled env must be unchanged, got %v", off)
	}
	if len(on) != len(base)+1 || !slices.Equal(on[:len(base)], base) {
		t.Fatalf("enabled env must equal base plus one appended entry: %v", on)
	}
}

func TestProxyRecreate_TriggeredByUDPToggle(t *testing.T) {
	domains := []string{"example.com"}
	cidrs := []string{"10.0.0.0/8"}
	off := proxyFingerprint(domains, cidrs, nil, false)
	on := proxyFingerprint(domains, cidrs, nil, true)
	if off == on {
		t.Fatalf("toggling UDP egress must change the recreate trigger, both %q", off)
	}
	if on != proxyFingerprint(domains, cidrs, nil, true) || off != proxyFingerprint(domains, cidrs, nil, false) {
		t.Fatal("fingerprint must be deterministic for a given flag")
	}
	if off != scopeFingerprint(domains, cidrs, nil) {
		t.Fatal("UDP-off fingerprint must equal the pre-feature scope fingerprint")
	}
}
