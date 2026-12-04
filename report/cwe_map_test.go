package report

import "testing"

// Level 1 pins: substring table, first-match, case/space-insensitive,
// longest-pattern precedence over bare-word patterns.

func TestCWEResolverTable(t *testing.T) {
	r := DefaultCWEResolver()
	cases := []struct {
		cls, name string
		id        string
	}{
		{"xss", "reflected xss in search param", "CWE-79"},
		{"sqli", "sqli in login form field", "CWE-89"},
		{"ssrf", "ssrf through image proxy", "CWE-918"},
		{"redirect", "open redirect via next param", "CWE-601"},
		{"deserialization", "deserialization of cookie payload", "CWE-502"},
		{"path_traversal", "path traversal in report download", "CWE-22"},
	}
	for _, c := range cases {
		got := r.Resolve(c.cls, c.name)
		if got.ID != c.id {
			t.Errorf("Resolve(%q,%q).ID = %q, want %q", c.cls, c.name, got.ID, c.id)
		}
		if got.Source != "table" {
			t.Errorf("Resolve(%q,%q).Source = %q, want table", c.cls, c.name, got.Source)
		}
	}
	got := r.Resolve("xss", "reflected")
	if got.URL != "https://cwe.mitre.org/data/definitions/79.html" {
		t.Errorf("URL = %q, want canonical cwe.mitre.org URL", got.URL)
	}
}

// Level 2 pins are data-dependent on the embedded knowledge/data/cwe.json —
// the pack search is token-strict containsAll (every query token must appear
// in the entry text). Verified against the checked-in pack (2026-12-04):
//
//	"command injection"  => CWE-91   (CWE-78's text never contains "injection")
//	"buffer overflow"    => CWE-121  Stack-based Buffer Overflow
//	"integer overflow"   => CWE-190  Integer Overflow or Wraparound
//	"prototype pollution" => NOHITS  (no entry text carries both tokens)
//
// Descriptive names add tokens most entries lack ("via", "parser", ...), so
// when "<class> <name>" misses the resolver retries the bare class. Both
// paths are covered below; pins break only if the embedded pack changes,
// which the gate should surface.

func TestCWEResolverPackFallback(t *testing.T) {
	r := DefaultCWEResolver()
	// combined misses (extra tokens dilute containsAll) -> retry bare class
	if got := r.Resolve("command_injection", "os command injection via subprocess").ID; got != "CWE-91" {
		t.Fatalf("command_injection+name = %q, want CWE-91 (pack pin)", got)
	}
	// combined == bare class -> direct hit
	if got := r.Resolve("buffer_overflow", "").ID; got != "CWE-121" {
		t.Fatalf("buffer_overflow = %q, want CWE-121 (pack pin)", got)
	}
	// combined misses -> retry bare class
	if got := r.Resolve("integer_overflow", "native parser wraps").ID; got != "CWE-190" {
		t.Fatalf("integer_overflow+name = %q, want CWE-190 (pack pin)", got)
	}
	if r := r.Resolve("buffer_overflow", ""); r.Source != "pack" || r.Name == "" {
		t.Fatalf("pack hit must carry Source=pack + canonical name, got %+v", r)
	}
}

// Level 3: nothing matches (not even the pack) -> internal slug, deterministic.

func TestCWEResolverFallbackSlug(t *testing.T) {
	r := DefaultCWEResolver()
	ref := r.Resolve("http_verb_clash", "put accepted but get wins")
	if ref.ID != "ARTX-http-verb-clash" {
		t.Fatalf("ID = %q, want ARTX-http-verb-clash", ref.ID)
	}
	if ref.Source != "fallback" || ref.Name != "" || ref.URL != "" {
		t.Fatalf("fallback ref must carry no canonical fields, got %+v", ref)
	}
	if ref := r.Resolve("", ""); ref.ID != "ARTX-" {
		t.Fatalf("empty class = %q, want ARTX-", ref.ID)
	}
}
