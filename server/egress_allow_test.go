package server

import (
	"reflect"
	"testing"
)

func TestParseEgressAllowList(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"mixed separators + case + dedup + wildcard", "github.com, PyPI.org\n*.npmjs.com\n\n github.com ;.crt.sh", []string{"github.com", "pypi.org", "npmjs.com", "crt.sh"}},
		{"newlines only", "a.com\nb.com\n", []string{"a.com", "b.com"}},
	}
	for _, c := range cases {
		got := parseEgressAllowList(c.in)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: parseEgressAllowList(%q) = %v, want %v", c.name, c.in, got, c.want)
		}
	}
}

func TestSplitEgressAllow(t *testing.T) {
	doms, cidrs := splitEgressAllow([]string{"github.com", "10.0.0.0/8", "8.8.8.8", "go.dev", "2001:db8::1"})
	wantDoms := []string{"github.com", "go.dev"}
	wantCIDRs := []string{"10.0.0.0/8", "8.8.8.8", "2001:db8::1"}
	if !reflect.DeepEqual(doms, wantDoms) {
		t.Errorf("domains = %v, want %v", doms, wantDoms)
	}
	if !reflect.DeepEqual(cidrs, wantCIDRs) {
		t.Errorf("cidrs = %v, want %v", cidrs, wantCIDRs)
	}
}
