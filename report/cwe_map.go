package report

import (
	"regexp"
	"strings"
	"sync"
	"unicode"

	"github.com/Autumn-27/artex/knowledge"
)

// CWERef identifies the weakness a finding maps to, in decreasing confidence:
// a canonical CWE id (substring table first, then the embedded knowledge pack)
// or an internal ARTX-<slug> marker when no source matched. Fallback refs keep
// exports SARIF-valid: ruleId stays unique per finding class and the raw slug
// remains visible downstream (the finding's vulnclass is unchanged in the DB).
type CWERef struct {
	ID     string // "CWE-79" or "ARTX-http-verb-clash"
	Name   string // canonical CWE name; "" for fallback refs
	Source string // "table" | "pack" | "fallback"
	URL    string // cwe.mitre.org definition URL; "" when the source has none
}

// ResolveCWE is the resolver callback contract SARIF takes: (ref, true) means
// the class resolved to a canonical CWE; (_, false) means the exporter must
// synthesize its own ARTX-<slug> rule.
type ResolveCWE func(vulnclass, name string) (CWERef, bool)

// cweTable: substring patterns mapped to canonical CWEs. First match wins, so
// more specific (multi-word) patterns precede bare-word ones they contain.
// Only widely-documented ids are listed; anything absent falls through to the
// knowledge pack, then to the internal slug.
// Pinned pairs follow docs/superpowers/plans/2026-12-03-artex-onda5
// ("Regras pinadas", Task 2); first match wins, so specific multi-word
// patterns precede the bare-word ones they contain.
var cweTable = []struct{ pat, id, name string }{
	// SSRF family
	{"server-side request forgery", "CWE-918", "Server-Side Request Forgery (SSRF)"},
	{"ssrf", "CWE-918", "Server-Side Request Forgery (SSRF)"},
	// XXE family
	{"xml external entity", "CWE-611", "XML External Entity (XXE) Problem"},
	{"xxe", "CWE-611", "XML External Entity (XXE) Problem"},
	// XSS family
	{"cross-site scripting", "CWE-79", "XSS"},
	{"xss", "CWE-79", "XSS"},
	// SQL injection family
	{"sql injection", "CWE-89", "SQL Injection"},
	{"sqli", "CWE-89", "SQL Injection"},
	{"sql", "CWE-89", "SQL Injection"},
	// Path/traversal family
	{"directory traversal", "CWE-22", "Path Traversal"},
	{"path traversal", "CWE-22", "Path Traversal"},
	{"traversal", "CWE-22", "Path Traversal"},
	{"lfi", "CWE-22", "Path Traversal"},
	{"rfi", "CWE-22", "Path Traversal"},
	// Code/template injection family
	{"remote code execution", "CWE-94", "Code Injection"},
	{"server-side template injection", "CWE-94", "Code Injection"},
	{"ssti", "CWE-94", "Code Injection"},
	{"template", "CWE-94", "Code Injection"},
	// Deserialization family
	{"insecure deserialization", "CWE-502", "Deserialization of Untrusted Data"},
	{"deserializ", "CWE-502", "Deserialization of Untrusted Data"},
	// CSRF family
	{"cross-site request forgery", "CWE-352", "Cross-Site Request Forgery (CSRF)"},
	{"csrf", "CWE-352", "Cross-Site Request Forgery (CSRF)"},
	// Broken access / IDOR family
	{"broken object reference", "CWE-639", "Authorization Bypass Through User-Controlled Key"},
	{"broken access", "CWE-639", "Authorization Bypass Through User-Controlled Key"},
	{"idor", "CWE-639", "Authorization Bypass Through User-Controlled Key"},
	// Missing authorization / privesc family
	{"privilege escalation", "CWE-862", "Missing Authorization"},
	{"privilege", "CWE-862", "Missing Authorization"},
	{"privesc", "CWE-862", "Missing Authorization"},
	{"authorization", "CWE-862", "Missing Authorization"},
	// Authentication families
	{"missing authentication", "CWE-306", "Missing Authentication for Critical Function"},
	{"authentication bypass", "CWE-287", "Improper Authentication"},
	{"auth bypass", "CWE-287", "Improper Authentication"},
	{"broken authentication", "CWE-287", "Improper Authentication"},
	{"authentication", "CWE-287", "Improper Authentication"},
	// Transport/crypto family
	{"insecure transport", "CWE-319", "Cleartext Transmission of Sensitive Information"},
	{"cleartext", "CWE-319", "Cleartext Transmission of Sensitive Information"},
	{"tls misconfiguration", "CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"},
	{"weak cipher", "CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"},
	{"weak cryptography", "CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"},
	{"weak hash", "CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"},
	{"crypto", "CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"},
	{"insecure random", "CWE-338", "Use of Cryptographically Weak PRNG"},
	// Session family
	{"session fixation", "CWE-384", "Session Fixation"},
	{"session", "CWE-384", "Session Fixation"},
	{"cookie flags", "CWE-614", "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"},
	// Information disclosure family
	{"exposure of sensitive information", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	{"sensitive information exposure", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	{"information disclosure", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	{"disclosure", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	{"leak", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	{"info", "CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"},
	// Redirect family
	{"open redirect", "CWE-601", "URL Redirection to Untrusted Site ('Open Redirect')"},
	{"redirect", "CWE-601", "URL Redirection to Untrusted Site ('Open Redirect')"},
	// Caching
	{"cache poisoning", "CWE-1188", "Incomplete Identification"},
	// Race / timing family
	{"race", "CWE-367", "Race Condition"},
	{"timing", "CWE-367", "Race Condition"},
	// Brute force / configuration
	{"brute force", "CWE-307", "Brute Force"},
	{"misconfig", "CWE-16", "Configuration"},
	// Hard-coded credentials / secrets family
	{"hardcoded credential", "CWE-798", "Use of Hard-coded Credential"},
	{"hardcoded secret", "CWE-798", "Use of Hard-coded Credential"},
	{"hardcoded key", "CWE-798", "Use of Hard-coded Credential"},
	{"hard-cod", "CWE-798", "Use of Hard-coded Credential"},
	{"key leak", "CWE-798", "Use of Hard-coded Credential"},
	{"secret", "CWE-798", "Use of Hard-coded Credential"},
	// Clickjacking
	{"clickjacking", "CWE-1021", "Clickjacking"},
	// Denial of service family
	{"denial of service", "CWE-400", "Uncontrolled Resource Consumption"},
	{"service", "CWE-400", "Uncontrolled Resource Consumption"},
}

var cweIDPattern = regexp.MustCompile(`^CWE-\d+$`)

// cweOnce lazily loads the embedded knowledge pack once; a malformed pack
// degrades the resolver to table+fallback instead of breaking exports.
var (
	cweOnce sync.Once
	cwePack *knowledge.Pack
)

func defaultCPack() *knowledge.Pack {
	cweOnce.Do(func() {
		p, err := knowledge.Default()
		if err == nil {
			cwePack = p
		}
	})
	return cwePack
}

// CWEResolver answers "what CWE is this finding class?" for one process.
type CWEResolver struct{}

// DefaultCWEResolver returns the production resolver: substring table first,
// then the embedded pack (first hit with a parseable CWE id — candidates
// without one drop out), then the ARTX-<slug> fallback.
func DefaultCWEResolver() *CWEResolver { return &CWEResolver{} }

// Resolve applies the three confidence levels (table, pack, slug). Fallback
// refs are still returned — callers distinguish via Source == "fallback".
func (r *CWEResolver) Resolve(vulnclass, name string) CWERef {
	text := strings.ToLower(strings.TrimSpace(vulnclass + " " + name))
	for _, e := range cweTable {
		if strings.Contains(text, e.pat) {
			return CWERef{ID: e.id, Name: e.name, Source: "table", URL: cweURI(e.id)}
		}
	}
	// Pack search is token-strict containsAll: descriptive names add tokens
	// most entries lack, so the combined query often misses where the bare
	// class hits. Try "<class> <name>" first (the plan-pinned form), then the
	// bare class; either way only parseable CWE ids count.
	pack := defaultCPack()
	if pack != nil {
		base := strings.ToLower(strings.ReplaceAll(vulnclass, "_", " "))
		combined := strings.TrimSpace(base + " " + strings.ToLower(name))
		for _, q := range []string{combined, base} {
			if q == "" {
				continue
			}
			hits, _, err := pack.Search("cwe", q, 1)
			if err != nil {
				continue
			}
			for _, h := range hits {
				if m := cweIDPattern.FindString(h.ID); m != "" {
					return CWERef{ID: m, Name: h.Name, Source: "pack", URL: h.URL}
				}
			}
		}
	}
	return CWERef{ID: "ARTX-" + cweSlug(vulnclass), Source: "fallback"}
}

// Callback adapts the resolver to the SARIF contract: canonical hits carry
// ok=true; slug fallbacks degrade to ({}, false) so the exporter synthesizes
// its own ARTX rule from the raw class.
func (r *CWEResolver) Callback() ResolveCWE {
	return func(vulnclass, name string) (CWERef, bool) {
		ref := r.Resolve(vulnclass, name)
		if ref.Source == "fallback" {
			return CWERef{}, false
		}
		return ref, true
	}
}

func cweURI(id string) string {
	return "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(id, "CWE-") + ".html"
}

// cweSlug lowercases and hyphenates the class ("sso_session_fixation" ->
// "sso-session-fixation"); non-alphanumerics collapse to single '-'.
func cweSlug(class string) string {
	var b strings.Builder
	prevSep := true
	for _, r := range class {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
			prevSep = false
		default:
			if !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
