package db

import "testing"

// DomainKey is the single canonical key scope and assets share: Unicode
// domains key to their IDNA A-label, matching canonicalScopeDomain.
func TestDomainKeyCanonicalizesIDNA(t *testing.T) {
	for in, want := range map[string]string{
		"bücher.example":        "xn--bcher-kva.example",
		"BÜCHER.Example.":       "xn--bcher-kva.example",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"api.example.com":       "api.example.com",
		"192.0.2.1":             "192.0.2.1",
		"":                      "",
	} {
		if got := DomainKey(in); got != want {
			t.Errorf("DomainKey(%q) = %q, want %q", in, got, want)
		}
		if got := canonicalScopeDomain(in); got != want {
			t.Errorf("canonicalScopeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
