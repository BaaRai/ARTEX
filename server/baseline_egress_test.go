package server

import "testing"

func TestBaselineEgressScope(t *testing.T) {
	hosts, cidrs := baselineEgressScope("loci-readonly-shim, 192.168.112.4/32")
	if len(hosts) != 1 || hosts[0] != "loci-readonly-shim" {
		t.Fatalf("hosts = %v, want [loci-readonly-shim]", hosts)
	}
	if len(cidrs) != 1 || cidrs[0] != "192.168.112.4/32" {
		t.Fatalf("cidrs = %v, want [192.168.112.4/32]", cidrs)
	}
}

func TestBaselineEgressScopeEmpty(t *testing.T) {
	hosts, cidrs := baselineEgressScope("")
	if hosts != nil || cidrs != nil {
		t.Fatalf("empty input -> hosts=%v cidrs=%v, want nil nil", hosts, cidrs)
	}
}
