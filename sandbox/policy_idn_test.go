package sandbox

import "testing"

// Task scope is stored as the operator typed it, while clients ask for the
// punycode name. Both spellings of one name must get the same decision.
func TestScopeDomainMatchesBothIDNSpellings(t *testing.T) {
	for _, spelling := range []string{"bücher.example", "Bücher.Example.", "xn--bcher-kva.example"} {
		for _, exact := range []bool{false, true} {
			entry := spelling
			if exact {
				entry = "=" + spelling
			}
			p, err := NewEgressPolicy("1", []string{entry}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"xn--bcher-kva.example", "XN--BCHER-KVA.example.", "bücher.example", "BÜCHER.example"} {
				if !p.HostInScope(host) || !p.AllowsDomain(host) {
					t.Errorf("scope %q refuses %q", entry, host)
				}
			}
			for _, host := range []string{"www.xn--bcher-kva.example", "www.bücher.example"} {
				if got := p.HostInScope(host); got == exact {
					t.Errorf("scope %q: HostInScope(%q) = %v", entry, host, got)
				}
			}
			for _, host := range []string{"evilxn--bcher-kva.example", "evilbücher.example", "bucher.example", "xn--bcher-kva.example.test", "example"} {
				if p.HostInScope(host) {
					t.Errorf("scope %q allows %q", entry, host)
				}
			}
		}
	}
}
