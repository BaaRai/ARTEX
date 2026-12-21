package sandbox

import (
	"net/netip"
	"os"
	"regexp"
	"testing"
)

// chartNeverLiterals reads the address literals of the chart's sandboxRanges
// helper, which is the string the admission policy compares against
// ARTEX_NEVER_CIDRS.
func chartNeverLiterals(t *testing.T) []netip.Prefix {
	t.Helper()
	raw, err := os.ReadFile("../deploy/helm/artex/templates/_helpers.tpl")
	if err != nil {
		t.Fatalf("read the chart helper: %v", err)
	}
	// Only the lines that build $never: the same helper also names the
	// default-denied ranges, which the proxy is allowed to reach inside a scope.
	var lines []byte
	for _, line := range regexp.MustCompile(`(?m)^\{\{- \$never[^\n]*`).FindAll(raw, -1) {
		lines = append(lines, line...)
		lines = append(lines, '\n')
	}
	if len(lines) == 0 {
		t.Fatal("no $never list found in _helpers.tpl")
	}
	var out []netip.Prefix
	for _, m := range regexp.MustCompile(`"([0-9A-Fa-f:.]+/[0-9]{1,3})"`).FindAllSubmatch(lines, -1) {
		p, err := netip.ParsePrefix(string(m[1]))
		if err != nil {
			t.Fatalf("chart literal %q: %v", m[1], err)
		}
		out = append(out, p.Masked())
	}
	return out
}

// TestChartNeverListMatchesTheProxy keeps the two copies of the never list in
// step. Admission refuses a proxy pod unless ARTEX_NEVER_CIDRS equals the
// chart's string, so an address added to one side only is an outage on a
// Kubernetes install, and a missing one is a bypass.
func TestChartNeverListMatchesTheProxy(t *testing.T) {
	chart := chartNeverLiterals(t)
	inChart := map[netip.Prefix]bool{}
	for _, p := range chart {
		inChart[p] = true
	}
	inGo := map[netip.Prefix]bool{}
	for _, c := range neverCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("never list holds %q: %v", c, err)
		}
		inGo[p.Masked()] = true
		if !inChart[p.Masked()] {
			t.Errorf("%s is in the proxy's never list but not in the chart's", p.Masked())
		}
	}
	for _, p := range chart {
		if !inGo[p] {
			t.Errorf("%s is in the chart's never list but not in the proxy's", p)
		}
	}
}
