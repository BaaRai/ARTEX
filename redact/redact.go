// Package redact removes credentials, tokens and sensitive personal data from
// text before ARTEX stores it as evidence or transmits it anywhere (spec P0.4).
// It is deterministic and conservative: it replaces matched secrets with a
// fixed placeholder, never logs what it removed, and leaves non-secret text
// intact so findings stay useful. It does not attempt to be a DLP system; it
// targets the high-confidence secret shapes that show up in HTTP traffic, tool
// output and logs.
package redact

import (
	"net/url"
	"regexp"
	"strings"
)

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
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                // AWS access key id
	regexp.MustCompile(`ASIA[0-9A-Z]{16}`),                // AWS temporary access key id
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),      // GitHub tokens
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),    // GitHub fine-grained PAT
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),           // OpenAI-style secret keys
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),    // Slack tokens
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),           // Google API key
	regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),        // GitLab PAT
	regexp.MustCompile(`(?i)\bAIzaSy[0-9A-Za-z_-]{33}\b`), // Google (alt)
}

// labeledValuePatterns match "<sensitive-label> <sep> <value>" and redact only
// the value, keeping the label so the evidence still shows a secret was present.
// Each pattern's first capture group is the label/prefix that is preserved; the
// remaining capture groups are handled by redactLabeled. URL userinfo and cookie
// headers are handled by dedicated passes (redactURLCredentials, redactCookies).
var labeledValuePatterns = []*regexp.Regexp{
	// Authorization header (Bearer/Basic/etc.).
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(bearer|basic|token|negotiate|digest)?\s*[A-Za-z0-9._~+/=-]{8,}`),
	// Standalone "Bearer <token>".
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	// Quoted secret values: redact the ENTIRE quoted string, including spaces
	// and escaped quotes. Group 1 is the label plus the opening quote, group 2
	// is the value (escaped quotes allowed), group 3 is the closing quote.
	regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|x-api-key)\b"?\s*[:=]\s*")((?:\\.|[^"\\])*)(")`),
	// Unquoted key/value secrets in query strings, JSON or form bodies. The
	// value stops at the ordinary query/form delimiters ('&', ';', whitespace,
	// comma, closing brace).
	regexp.MustCompile(`(?i)("?\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id|x-api-key)\b"?\s*[:=]\s*"?)([^"'&;\s,}]{3,})`),
}

// urlLikePattern extracts scheme://... tokens (up to the first whitespace) so
// each can be parsed with net/url and have its userinfo password redacted.
var urlLikePattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+`)

// urlCredentialFallback matches userinfo credentials in a malformed URL token
// that net/url could not parse. The password (group 2) is consumed greedily
// through the LAST '@' of the authority without crossing '/', '?' or '#', so an
// embedded '@' inside the password (e.g. admin:p@ss@host) is fully redacted.
var urlCredentialFallback = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/?#\s@]+:)([^/?#\s]+)(@)`)

// headerCookiePattern matches a Cookie or Set-Cookie header line. Group 1 is the
// header name and separator (preserved), group 2 is the optional "set-" prefix
// (present for Set-Cookie), group 3 is the header value (the cookie body).
var headerCookiePattern = regexp.MustCompile(`(?i)(\b(set-)?cookie\s*:\s*)(.*)`)

// cookiePairPattern matches a single "name=value" cookie pair within a Cookie
// header body. Group 1 is "name=" (preserved), group 2 is the value.
var cookiePairPattern = regexp.MustCompile(`([^=;]+=)([^;]*)`)

// String redacts secrets from s and returns the sanitized copy.
func String(s string) string {
	if s == "" {
		return s
	}
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, Placeholder)
	}
	s = redactCookies(s)
	s = redactURLCredentials(s)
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
// (the label / prefix) and replaces the value with the placeholder. When the
// pattern captures a trailing delimiter (a closing quote), that delimiter is
// preserved so the surrounding structure stays intact.
func redactLabeled(re *regexp.Regexp) func(string) string {
	return func(match string) string {
		sub := re.FindStringSubmatch(match)
		if len(sub) < 2 {
			return Placeholder
		}
		prefix := sub[1]
		// A trailing closing-quote group is preserved (quoted-value pattern).
		if n := len(sub); n >= 3 && sub[n-1] == `"` {
			return prefix + Placeholder + `"`
		}
		return prefix + Placeholder
	}
}

// redactURLCredentials redacts the password of any "scheme://user:password@host"
// userinfo. Well-formed URLs are parsed with net/url; malformed tokens fall back
// to urlCredentialFallback, which consumes the password through the last '@' of
// the authority.
func redactURLCredentials(s string) string {
	return urlLikePattern.ReplaceAllStringFunc(s, func(token string) string {
		// Separate trailing punctuation that commonly abuts a URL in prose or
		// JSON so it is not treated as part of the URL.
		trimmed := strings.TrimRight(token, `.,;)'"`)
		suffix := token[len(trimmed):]

		if u, err := url.Parse(trimmed); err == nil && u.User != nil {
			if _, hasPassword := u.User.Password(); hasPassword {
				return redactParsedURLPassword(trimmed) + suffix
			}
			// No password component: nothing to redact.
			return token
		}
		// Malformed URL: fall back to the greedy regex over the whole token.
		return urlCredentialFallback.ReplaceAllStringFunc(token, func(m string) string {
			sub := urlCredentialFallback.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			return sub[1] + Placeholder + sub[3]
		})
	})
}

// redactParsedURLPassword replaces the password span of a URL token that net/url
// has already confirmed carries userinfo with a password. It operates on the raw
// token (rather than url.String()) so the placeholder is emitted verbatim and not
// percent-encoded.
func redactParsedURLPassword(token string) string {
	schemeSep := strings.Index(token, "://")
	if schemeSep < 0 {
		return token
	}
	start := schemeSep + 3
	rest := token[start:]
	// The authority ends at the first '/', '?' or '#'.
	authority := rest
	tail := ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
		tail = rest[i:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return token // no userinfo
	}
	userinfo := authority[:at]
	hostAndAt := authority[at:] // includes the leading '@'
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return token // userinfo without a password
	}
	return token[:start] + userinfo[:colon+1] + Placeholder + hostAndAt + tail
}

// redactCookies redacts cookie values in Cookie and Set-Cookie headers. A Cookie
// header may carry multiple "name=value" pairs separated by ';' and EVERY value
// is redacted. A Set-Cookie header carries a single cookie value followed by
// attributes (Path=, Domain=, Max-Age=, Expires=, HttpOnly, Secure, SameSite=);
// only the cookie value is redacted and the attributes are left intact.
func redactCookies(s string) string {
	return headerCookiePattern.ReplaceAllStringFunc(s, func(m string) string {
		sub := headerCookiePattern.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		prefix, isSetCookie, body := sub[1], sub[2] != "", sub[3]

		if isSetCookie {
			// Only the first "name=value" is the cookie; everything after the
			// first ';' is attributes and must stay intact.
			first, rest := body, ""
			if i := strings.Index(body, ";"); i >= 0 {
				first, rest = body[:i], body[i:]
			}
			if eq := strings.Index(first, "="); eq >= 0 {
				first = first[:eq+1] + Placeholder
			}
			return prefix + first + rest
		}

		// Cookie header: redact the value of every pair.
		redactedBody := cookiePairPattern.ReplaceAllStringFunc(body, func(pair string) string {
			ps := cookiePairPattern.FindStringSubmatch(pair)
			if len(ps) < 3 {
				return pair
			}
			return ps[1] + Placeholder
		})
		return prefix + redactedBody
	})
}
