package intercept

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Credential attack tools and form submitting scanner modes send state
// changing requests: a login attempt writes auth state (sessions, lockout
// counters) even when it fails, and katana automatic form fill submits the
// forms it finds. None of them spells the request with the method or body
// flags the HTTP client checks read, so they classified read-only, and a
// bare hydra or ncrack target (no scheme, no path) extracted no host at
// all, leaving the mutation with no host to baseline or lease.

// hydraValueShorts and ncrackValueShorts are the short options that take
// the next word as their value, so the value is not read as the target.
const (
	hydraValueShorts  = "lLpPxestwWoMCbm" // login, password, charset, port, tasks, wait, output, target file, combo file, module options
	ncrackValueShorts = "UPpgTmiL"        // user and password files, ports, timing, module options, target list
)

// credentialScannerAction parses one hydra or ncrack invocation. It
// reports the target hosts it names and whether it sends credential
// attempts. Help and version output sends nothing. Any other invocation
// counts as mutating, including one whose target only exists at run time
// (no host is returned then, so callers fail closed) and one reading its
// targets from a file. prog is already lower-cased.
func credentialScannerAction(prog string, rest []callWord) (hosts []string, mutating bool) {
	valueShorts := hydraValueShorts
	if prog == "ncrack" {
		valueShorts = ncrackValueShorts
	}
	var positionals []callWord
	sawArg := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		tok := wordPrefix(w)
		if w.Literal && (tok == "-h" || tok == "--help" || tok == "-V" || tok == "--version") {
			return nil, false
		}
		if w.Literal && tok == "--" {
			positionals = append(positionals, rest[i+1:]...)
			sawArg = true
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			sawArg = true
			// A lone short option in the value set consumes the
			// next word; attached values (-ladmin, -s2222) and
			// long options with = carry their own. A long option
			// without = may still take the next word (ncrack
			// --user file), which is then not a target.
			if len(tok) == 2 && strings.ContainsRune(valueShorts, rune(tok[1])) && i+1 < len(rest) {
				i++
			} else if strings.HasPrefix(tok, "--") && !strings.Contains(tok, "=") &&
				credentialScannerLongValue(prog, tok[2:]) && i+1 < len(rest) {
				i++
			}
			continue
		}
		sawArg = true
		positionals = append(positionals, w)
	}
	if !sawArg {
		return nil, false
	}
	// Hydra positionals are [target] service [module options], or one
	// service://target word. Ncrack positionals are all targets, each
	// host[:port] or host[:service]. Only literal words name a host.
	for idx, w := range positionals {
		if !w.Literal {
			continue
		}
		if prog == "hydra" && idx > 0 {
			break
		}
		if host := credentialTargetHost(w.Value); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts, true
}

// credentialScannerLongValue reports whether a long option takes the
// next word as its value for the given tool.
func credentialScannerLongValue(prog, name string) bool {
	if prog != "ncrack" {
		return false
	}
	switch name {
	case "user", "pass", "connection-limit", "nsock-engine", "resume",
		"timing", "service":
		return true
	}
	return false
}

// credentialTargetHost extracts the host from one hydra or ncrack target
// word: a bare host, host:port, host:service, a URL, or hydra's
// service://host[:port][/options] form. A word that names no host (a
// service name such as http-post-form, a file path) returns "".
func credentialTargetHost(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.HasPrefix(tok, "/") {
		return ""
	}
	if strings.Contains(tok, "://") {
		if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		return ""
	}
	host := tok
	if h, _, err := net.SplitHostPort(tok); err == nil {
		host = h
	} else if i := strings.LastIndex(tok, ":"); i > 0 && !strings.Contains(tok[:i], ":") {
		// host:service or host:port without brackets.
		host = tok[:i]
	}
	host = strings.Trim(host, "[]")
	if host == "" || strings.ContainsAny(host, "/^$*?") {
		return ""
	}
	// A bare service name carries no dot and is not an address; a real
	// target is a hostname, an IP, or a single label host the operator
	// named. Service names are the one positional that is not a host,
	// and hydra's is read separately, so a dotless word here is a host
	// only when it is not a known service spelling.
	if !strings.Contains(host, ".") && hydraServiceNames[strings.ToLower(host)] {
		return ""
	}
	return host
}

// hydraServiceNames are service spellings that can sit in the target
// position of the service:// form's sibling syntax or be mistaken for a
// host when the target is omitted. Only the form-like names matter for
// host extraction; the rest guard the dotless case.
var hydraServiceNames = strSet(
	"http-post-form", "https-post-form", "http-get-form", "https-get-form",
	"http-head", "https-head", "http-get", "https-get", "http-post",
	"https-post", "ssh", "ftp", "telnet", "smtp", "pop3", "imap", "rdp",
	"smb", "mysql", "postgres", "mssql", "oracle", "mongodb", "redis",
	"vnc", "ldap", "snmp", "sip", "xmpp", "cisco", "socks5", "http-proxy",
	"https-proxy", "adam6500", "asterisk", "cvs", "firebird", "icq",
	"irc", "memcached", "nntp", "pcanywhere", "pcnfs", "rexec", "rlogin",
	"rsh", "sapr3", "smtps", "svn", "teamspeak", "vmauthd",
)

// scannerModeMutating covers the mutating modes of the GET-first scanners
// that are also HTTP clients: katana automatic form fill submits forms,
// and dalfox takes its method from --method/-X, whose value the flag
// patterns only see when it is a literal mutating method in the rendered
// text. A dalfox method only known at run time fails closed. Plain
// crawling and read-only scans return false. prog is already lower-cased.
func scannerModeMutating(prog string, rest []callWord) bool {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		tok := wordPrefix(w)
		name, val, hasVal := strings.Cut(strings.TrimLeft(tok, "-"), "=")
		switch prog {
		case "katana":
			if name == "aff" || name == "automatic-form-fill" {
				// -aff=false turns the mode back off.
				if hasVal && (val == "false" || val == "0") && w.Literal {
					continue
				}
				return true
			}
		case "dalfox":
			if name == "method" || tok == "-X" || strings.HasPrefix(tok, "-X") && len(tok) > 2 {
				value, known := val, hasVal && w.Literal
				if tok == "-X" || name == "method" && !hasVal {
					if i+1 < len(rest) {
						value, known = rest[i+1].Value, rest[i+1].Literal
						i++
					} else {
						return true
					}
				} else if strings.HasPrefix(tok, "-X") {
					value, known = strings.TrimPrefix(tok, "-X"), w.Literal
				}
				if !known || isMutatingHTTPMethod(value) {
					return true
				}
			}
		}
	}
	return false
}

// credentialScannerTextRe is the shallow-text fallback for an unparseable
// command: a hydra or ncrack invocation with any argument, a dalfox
// method or body flag, or katana form fill. Help output is excluded by
// the parsed path; in raw text a help flag after the program name is
// still read as an invocation, which fails closed.
var credentialScannerTextRe = regexp.MustCompile(
	`(?i)(?:^|[;&|]\s*)(?:hydra|ncrack)\s+\S` +
		`|(?:^|[;&|]\s*)katana\b[^;&|]*\s-(?:aff|automatic-form-fill)\b` +
		`|(?:^|[;&|]\s*)dalfox\b[^;&|]*\s(?:--method[=\s]+(?:POST|PUT|PATCH|DELETE)\b|--data(?:[=\s]|$))`)
