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
//     explicit-secret pass leaves "[redacted]" in a userinfo), so it is read as
//     a credential instead.
//   - With no '/', '?' or '#' before the first '@', that run is the credential.
//   - Otherwise a ':' in the authority (the part before the first '/', '?' or
//     '#') makes it a credential, unless the text after that ':' is a port
//     number, which is a host:port and not a password.
//   - The credential then ends at the last '@' whose preceding gap holds no
//     '/', '?' or '#': a delimiter before the next '@' means the credential
//     already ended and the rest is a path.
//
// Every token is scanned for further URLs, so a URL nested in a query is masked
// too, and the scan is linear in the text length.
func maskURLUserinfo(s string) string {
	var b strings.Builder
	for {
		loc := urlSchemeRe.FindStringIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:loc[1]])
		s = s[loc[1]:]
		token := s
		if end := strings.IndexAny(s, " \t\r\n\v\f"); end >= 0 {
			token = s[:end]
		}
		userinfo, ok := urlCredential(token)
		if !ok {
			// No credential here: look inside the token for another URL.
			continue
		}
		b.WriteString(Redacted + "@")
		s = userinfo
	}
}

// urlCredential returns what follows the credential of a URL token and whether
// there was one (see maskURLUserinfo).
func urlCredential(token string) (string, bool) {
	if strings.HasPrefix(token, "[") {
		close := strings.IndexByte(token, ']')
		if close > 0 && strings.IndexByte(token[:close], ':') > 0 {
			if at := strings.IndexByte(token[:close], '@'); at >= 0 {
				return token[at+1:], true
			}
			return "", false
		}
	}
	first := strings.IndexByte(token, '@')
	if first < 0 {
		return "", false
	}
	pre := token[:first]
	if !strings.ContainsAny(pre, "/?#") {
		// "user:pass@host", "token@host", or a password that itself holds '@'.
		return token[credentialEnd(token, first)+1:], true
	}
	authority := pre
	if cut := strings.IndexAny(pre, "/?#"); cut >= 0 {
		authority = pre[:cut]
	}
	colon := strings.IndexByte(authority, ':')
	if colon < 0 || isPortNumber(authority[colon+1:]) {
		return "", false
	}
	return token[credentialEnd(token, first)+1:], true
}

// credentialEnd walks the '@' positions after first and returns the last one
// whose preceding gap holds no '/', '?' or '#'.
func credentialEnd(token string, first int) int {
	end := first
	for {
		next := strings.IndexByte(token[end+1:], '@')
		if next < 0 {
			return end
		}
		next += end + 1
		if strings.ContainsAny(token[end+1:next], "/?#") {
			return end
		}
		end = next
	}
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
