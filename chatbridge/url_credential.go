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
//     is a credential.
//   - With no '/', '?' or '#' before the first '@', everything before it is the
//     credential.
//   - Otherwise a ':' in the authority (the part before the first '/', '?' or
//     '#') makes it a credential, unless the text after that ':' is a port
//     number, which is a host:port and not a password.
//   - The credential then ends at the last '@' that is followed by a host: an
//     '@' in a path stays in the path.
func maskURLUserinfo(s string) string {
	var b strings.Builder
	for {
		loc := urlSchemeRe.FindStringIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:loc[1]])
		rest := s[loc[1]:]
		token, after := rest, ""
		if end := strings.IndexAny(rest, " \t\r\n\v\f"); end >= 0 {
			token, after = rest[:end], rest[end:]
		}
		if userinfo, ok := urlCredential(token); ok {
			b.WriteString(Redacted + "@" + userinfo)
		} else {
			b.WriteString(token)
		}
		s = after
	}
}

// urlCredential returns what follows the credential of a URL token and whether
// there was one (see maskURLUserinfo).
func urlCredential(token string) (string, bool) {
	if strings.HasPrefix(token, "[") {
		close := strings.IndexByte(token, ']')
		if close < 0 {
			return "", false
		}
		if at := strings.IndexByte(token[:close], '@'); at >= 0 {
			return token[at+1:], true
		}
		return "", false
	}
	first := strings.IndexByte(token, '@')
	if first < 0 {
		return "", false
	}
	pre := token[:first]
	if !strings.ContainsAny(pre, "/?#") {
		// "user:pass@host", "token@host", or a password that itself holds '@'.
		end := first
		if strings.Contains(pre, ":") {
			for at := nextAt(token, first+1); at >= 0; at = nextAt(token, at+1) {
				if between := token[first+1 : at]; strings.ContainsAny(between, "./?#") {
					break
				}
				end = at
			}
		}
		return token[end+1:], true
	}
	authority := pre
	if cut := strings.IndexAny(pre, "/?#"); cut >= 0 {
		authority = pre[:cut]
	}
	colon := strings.IndexByte(authority, ':')
	if colon < 0 || isPortNumber(authority[colon+1:]) {
		return "", false
	}
	// The password itself may hold '@'. End the credential at the last '@' that
	// is followed by a host, so a later '@' in a path stays in the path.
	end := first
	for at := first; at >= 0; at = nextAt(token, at+1) {
		host := token[at+1:]
		if cut := strings.IndexAny(host, "/?#"); cut >= 0 {
			host = host[:cut]
		}
		if strings.ContainsAny(host, ".:") || strings.EqualFold(host, "localhost") {
			end = at
		}
	}
	return token[end+1:], true
}

func nextAt(s string, from int) int {
	if from >= len(s) {
		return -1
	}
	if i := strings.IndexByte(s[from:], '@'); i >= 0 {
		return from + i
	}
	return -1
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
