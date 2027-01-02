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
// Ncrack also spells some value options with two letters (-iL, -oN);
// those live in ncrackMultiValueShorts.
const (
	hydraValueShorts  = "lLpPxestTwWcoMCbm" // login, password, charset, port, tasks, wait, output, target file, combo file, module options
	ncrackValueShorts = "UPpgTm"            // user and password files, ports, timing, module options
)

var ncrackMultiValueShorts = strSet("iL", "iX", "oN", "oX", "oA")

// credentialScannerAction parses one hydra or ncrack invocation. It
// reports the target hosts it names and whether it sends credential
// attempts. Help and version output sends nothing. Any other invocation
// counts as mutating, including one whose target only exists at run time
// (no host is returned then, so callers fail closed) and one reading its
// targets from a file. prog is already lower-cased.
func credentialScannerAction(prog string, rest []callWord) (hosts []string, mutating bool) {
	// A brace group builds its words before the tool runs:
	// {example.com,ssh} arrives as the target and the service.
	// Expand it so the literal hosts it names are read. A genuine
	// runtime value stays nonliteral and names no host.
	if expanded, changed := expandBraceCallWords(rest); changed {
		rest = expanded
	}
	valueShorts := hydraValueShorts
	if prog == "ncrack" {
		valueShorts = ncrackValueShorts
	}
	var positionals []callWord
	sawArg := false
	targetFile := false // hydra -M: targets come from a file, the positional is the service
	truncated := false  // a brace remainder was not enumerated, so no help verdict is proven
	for _, w := range rest {
		if w.braceTruncated {
			truncated = true
		}
	}
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		tok := wordPrefix(w)
		// Help and version output sends nothing. The flags are
		// tool specific: hydra -V shows each credential attempt
		// and keeps running, while ncrack -V prints its version.
		if w.Literal && !w.expands && !truncated &&
			(tok == "-h" || tok == "--help" || tok == "--version" ||
				(prog == "ncrack" && tok == "-V")) {
			return nil, false
		}
		if w.Literal && tok == "--" {
			positionals = append(positionals, rest[i+1:]...)
			sawArg = true
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			sawArg = true
			// A short option in the value set consumes the next
			// word; attached values (-ladmin, -s2222) and long
			// options with = carry their own. An expansion
			// attached to the option word (-p"$PASS",
			// -vL"${USERS}.txt") is the value too, even though
			// wordPrefix stops at the option letters, so the
			// next word is not consumed. The split form
			// (-p "$PASS") still consumes its value word. A
			// long option without = may still take the next
			// word (ncrack --user file), which is then not a
			// target.
			attached := httpieWordUnknown(w)
			switch {
			case strings.HasPrefix(tok, "--"):
				if !attached && !strings.Contains(tok, "=") &&
					credentialScannerLongValue(prog, tok[2:]) && i+1 < len(rest) {
					i++
				}
			case prog == "ncrack" && len(tok) >= 3 && ncrackMultiValueShorts[tok[1:3]]:
				// -iL targets.txt, -oN results.txt: the file
				// name is the value, never a host. Attached
				// forms (-iLtargets.txt) carry their own.
				if !attached && len(tok) == 3 && i+1 < len(rest) {
					i++
				}
			case prog == "hydra":
				// Hydra bundles short options (-vL users.txt
				// is verbose plus a login file). Walk the
				// bundle to its first value option: at the
				// end of the word it consumes the next word,
				// with text after it that text is the value.
				for j := 1; j < len(tok); j++ {
					if tok[j] == '=' {
						break
					}
					if tok[j] == 'M' {
						targetFile = true
					}
					if strings.ContainsRune(valueShorts, rune(tok[j])) {
						if !attached && j == len(tok)-1 && i+1 < len(rest) {
							i++
						}
						break
					}
				}
			default:
				if !attached && len(tok) == 2 && strings.ContainsRune(valueShorts, rune(tok[1])) && i+1 < len(rest) {
					i++
				}
			}
			continue
		}
		sawArg = true
		positionals = append(positionals, w)
	}
	if !sawArg {
		return nil, false
	}
	if targetFile {
		// The targets live in the -M file and the positional is
		// the service, whatever it is spelled. No host is named,
		// so callers fail closed on the file based attack.
		return nil, true
	}
	// Hydra positionals are [target] service [module options], or one
	// service://target word. Ncrack positionals are all targets, each
	// host[:port] or host[:service], with optional per-target options
	// after a comma (example.com,cl=1). Only literal words name a
	// host. Whether a hydra positional is the target follows the
	// invocation, not a service name list: with a service after it
	// the first positional is the target even when it is spelled
	// like a service (a host named redis), and a lone service word
	// names no target.
	for idx, w := range positionals {
		if !w.Literal || w.expands {
			continue
		}
		if prog == "hydra" && idx > 0 {
			break
		}
		tok := w.Value
		allowServiceName := prog == "ncrack" || len(positionals) > 1
		if prog == "ncrack" {
			if cut := strings.IndexByte(tok, ','); cut >= 0 {
				tok = tok[:cut]
			}
		}
		if host := credentialTargetHost(tok, allowServiceName); host != "" {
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
// file path, or a lone service name when allowServiceName is false)
// returns "".
func credentialTargetHost(tok string, allowServiceName bool) string {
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
	// A dotless word in the target position is a single label host
	// the operator named, even when it is spelled like a service.
	// Only a lone hydra service word, with no target before it and
	// no service after it, is read as naming no host.
	if !allowServiceName && !strings.Contains(host, ".") &&
		hydraServiceNames[strings.ToLower(host)] {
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
				// -aff=false turns the mode back off, when the
				// value is fixed text and not an expansion
				// that only starts with the false spelling.
				if hasVal && (val == "false" || val == "0") && !httpieWordUnknown(w) {
					continue
				}
				return true
			}
		case "dalfox":
			// -d is the short form of --data and sets the
			// request body, separate (-d q=test), attached
			// (-dq=test), or expanding (-d"$BODY").
			if len(tok) >= 2 && tok[0] == '-' && tok[1] == 'd' {
				return true
			}
			if name == "method" || tok == "-X" || strings.HasPrefix(tok, "-X") && len(tok) > 2 {
				// A value built by expansion is not known
				// read-only just because its fixed prefix is
				// empty: {--method="$METHOD",--delay=0}
				// brace expands to a word whose Literal is
				// set while the method only exists at run
				// time, so it fails closed.
				value, known := val, hasVal && !httpieWordUnknown(w)
				if tok == "-X" || name == "method" && !hasVal {
					if i+1 < len(rest) {
						value, known = rest[i+1].Value, !httpieWordUnknown(rest[i+1])
						i++
					} else {
						return true
					}
				} else if strings.HasPrefix(tok, "-X") {
					value = strings.TrimPrefix(strings.TrimPrefix(tok, "-X"), "=")
					known = !httpieWordUnknown(w)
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
