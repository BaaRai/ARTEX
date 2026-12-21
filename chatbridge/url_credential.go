package chatbridge

import (
	"strings"
)

// maskURLUserinfo replaces the credential part of every URL in s with Redacted.
// A password can hold an unencoded '/', '?', '#' or '@', the way a pasted DSN
// does, so the credential cannot be told from a host:port and a path by syntax
// alone. The rules pick the reading that cannot leak a password, and leave a URL
// with no credential alone:
//
//   - A '[' starts an IPv6 authority, which ends at ']': only an '@' inside it
//     is a credential. A bracket group with no ':' is not an address (the
//     explicit-secret pass leaves "[redacted]" in a userinfo), and one holding
//     an '@' is not an address either, since an address cannot contain one, so
//     both are read as a credential.
//   - With no '/', '?' or '#' before the first '@', that run is the credential.
//   - Otherwise a ':' in the authority (the part before the first '/', '?' or
//     '#') makes it a credential, unless the text after that ':' is a port
//     number, which is a host:port and not a password.
//   - The credential then ends at the last '@' whose preceding gap holds no
//     '/', '?' or '#': a delimiter before the next '@' means the credential
//     already ended and the rest is a path.
//
// Every token is scanned for further URLs, so a URL nested in a query is masked
// too, and the text after a URL is kept.
func maskURLUserinfo(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		token, rest := s, ""
		if end := strings.IndexAny(s, " \t\r\n\v\f"); end >= 0 {
			token, rest = s[:end], s[end:]
		}
		b.WriteString(maskTokenCredentials(token))
		if rest == "" {
			return b.String()
		}
		b.WriteString(rest[:1])
		s = rest[1:]
	}
	return b.String()
}

// maskTokenCredentials masks the credential of every URL inside one
// whitespace-delimited token, keeping the rest of the token as it is.
func maskTokenCredentials(token string) string {
	// No '@' at or after a scheme means no credential can follow it, so the rest
	// of the token is written once instead of being rescanned per scheme.
	lastAt := strings.LastIndexByte(token, '@')
	var b strings.Builder
	for len(token) > 0 {
		loc := urlSchemeRe.FindStringIndex(token)
		if loc == nil || loc[1] > lastAt {
			b.WriteString(token)
			return b.String()
		}
		b.WriteString(token[:loc[1]])
		body := token[loc[1]:]
		userinfo, ok := urlCredential(body)
		if !ok {
			token = body
			continue
		}
		b.WriteString(Redacted + "@")
		token = userinfo
	}
	return b.String()
}

// urlCredential returns what follows the credential of a URL token and whether
// there was one (see maskURLUserinfo).
func urlCredential(token string) (string, bool) {
	if strings.HasPrefix(token, "[") {
		if close := strings.IndexByte(token, ']'); close > 0 {
			inner := token[:close]
			// An address has a ':' and no '@', and the authority ends there: a
			// port, a path or the end of the token follows. An '@' after the
			// bracket makes it a credential, not an address.
			address := strings.IndexByte(inner, ':') > 0 && strings.IndexByte(inner, '@') < 0
			if address && (close+1 >= len(token) || token[close+1] != '@') {
				return "", false
			}
		}
	}
	first := strings.IndexByte(token, '@')
	if first < 0 {
		return "", false
	}
	pre := token[:first]
	if !strings.ContainsAny(pre, "/?#") {
		// "user:pass@host", "token@host", or a password that itself holds '@'.
		return token[lastCredentialAt(token)+1:], true
	}
	authority := pre
	if cut := strings.IndexAny(pre, "/?#"); cut >= 0 {
		authority = pre[:cut]
	}
	colon := strings.IndexByte(authority, ':')
	if colon < 0 || isPortNumber(authority[colon+1:]) {
		return "", false
	}
	return token[lastCredentialAt(token)+1:], true
}

// lastCredentialAt returns the '@' that ends the credential: the first one
// followed by something that looks like a host, or the last one in the token
// when none does.
//
// A password may hold '/', '?' or '#' and even '@' ("user:p@ss/word@host"), so
// the end cannot be the first '@' as it used to be: that left "ss/word" in the
// text. It cannot simply be the last '@' either, because a URL whose path holds
// one ("user:pass@host/a@b") would lose its host and path. So a candidate is
// accepted when the text after it, up to the next '/', '?' or '#', looks like a
// host: it holds a '.', or a ':' (a port, or a bracketed address). When no
// candidate qualifies, the last '@' is used, which masks more rather than less.
func lastCredentialAt(token string) int {
	at := strings.IndexByte(token, '@')
	for {
		next := strings.IndexByte(token[at+1:], '@')
		if next < 0 {
			return at
		}
		next += at + 1
		gap := token[at+1 : next]
		if cut := strings.IndexAny(gap, "/?#"); cut >= 0 && looksLikeHost(gap[:cut]) {
			// The authority ended at this '@': what follows is a host and then a
			// path, so the rest of the token is not credential text.
			return at
		}
		at = next
	}
}

// looksLikeHost reports whether s ends an authority: a dotted name, or a name
// with a port.
func looksLikeHost(s string) bool {
	return strings.ContainsAny(s, ".:")
}

// isPortNumber reports whether s is a port and nothing else: digits up to the
// end of the authority.
func isPortNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
