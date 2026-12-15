// Package redact removes credentials, tokens and sensitive personal data from
// text before ARTEX stores it as evidence or transmits it anywhere (spec P0.4).
// It is deterministic and conservative: it replaces matched secrets with a
// fixed placeholder, never logs what it removed, and leaves non-secret text
// intact so findings stay useful. It does not attempt to be a DLP system; it
// targets the high-confidence secret shapes that show up in HTTP traffic, tool
// output and logs.
package redact

import "regexp"

// Placeholder replaces any redacted span.
const Placeholder = "[REDACTED]"

// secretPatterns match high-confidence secret shapes. Order does not matter;
// every pattern is applied. Each must be specific enough not to eat ordinary
// prose. Capture-group patterns keep a label and redact only the value.
var secretPatterns = []*regexp.Regexp{
	// PEM private keys (any type): redact the whole block.
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
	// JWTs: three base64url segments.
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
	// Cloud / provider API keys with distinctive prefixes.
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                      // AWS access key id
	regexp.MustCompile(`ASIA[0-9A-Z]{16}`),                      // AWS temporary access key id
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),            // GitHub tokens
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),          // GitHub fine-grained PAT
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),                 // OpenAI-style secret keys
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),          // Slack tokens
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),                 // Google API key
	regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),              // GitLab PAT
	regexp.MustCompile(`(?i)\bAIzaSy[0-9A-Za-z_-]{33}\b`),       // Google (alt)
}

// labeledValuePatterns match "<sensitive-label> <sep> <value>" and redact only
// the value, keeping the label so the evidence still shows a secret was present.
var labeledValuePatterns = []*regexp.Regexp{
	// Authorization header (Bearer/Basic/etc.).
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(bearer|basic|token|negotiate|digest)?\s*[A-Za-z0-9._~+/=-]{8,}`),
	// Standalone "Bearer <token>".
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	// key/value secrets in query strings, JSON or form bodies.
	regexp.MustCompile(`(?i)("?\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|x-api-key)\b"?\s*[:=]\s*"?)([^"'&\s,}]{3,})`),
	// userinfo credentials in URLs: scheme://user:password@host -> redact password.
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@/\s]+)(@)`),
	// Set-Cookie / Cookie values.
	regexp.MustCompile(`(?i)((?:set-)?cookie\s*[:=]\s*[^=;\s]+=)([^;\s]{6,})`),
}

// String redacts secrets from s and returns the sanitized copy.
func String(s string) string {
	if s == "" {
		return s
	}
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, Placeholder)
	}
	for _, re := range labeledValuePatterns {
		s = re.ReplaceAllStringFunc(s, redactLabeled(re))
	}
	return s
}

// Bytes redacts secrets from a byte slice.
func Bytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(String(string(b)))
}

// redactLabeled builds a replacer that keeps the pattern's first capture group
// (the label / prefix) and replaces the rest with the placeholder. For the URL
// userinfo pattern it also preserves the trailing '@'.
func redactLabeled(re *regexp.Regexp) func(string) string {
	return func(match string) string {
		sub := re.FindStringSubmatch(match)
		if len(sub) < 2 {
			return Placeholder
		}
		prefix := sub[1]
		// The URL userinfo pattern has a trailing '@' as its last group.
		if n := len(sub); n >= 2 && sub[n-1] == "@" {
			return prefix + Placeholder + "@"
		}
		return prefix + Placeholder
	}
}
