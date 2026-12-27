package server

import (
	"cmp"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	// reNameToken matches a word that may be the host of an allow rule which
	// reDomain does not read: "juiceshop", "bücher.example", "my_app.example.com".
	reNameToken = regexp.MustCompile(`([\p{L}\p{M}\p{N}_-]+(?:\.[\p{L}\p{M}\p{N}_-]+)*)(?::(\d{1,5}))?`)
	reIPv6Token = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	// reRangeEnd matches the rest of an IPv4 range: "-10.0.0.20", "-20".
	reRangeEnd    = regexp.MustCompile(`^(?:\s*[-–]\s*((?:\d{1,3}\.){3}\d{1,3})|-(\d{1,3}))\b`)
	reOtherHosts  = regexp.MustCompile(`(?i)\b(?:others?|else|rest)\b`)
	openingQuotes = "`\"'“‘<[(*_"
	closingQuotes = "`\"'”’>]*_"
)

// canonicalTargetHost spells a host the way the intercept rules compare it.
func canonicalTargetHost(host string) string {
	if ip, ok := db.CanonicalInterceptIP(host); ok {
		return ip
	}
	return db.CanonicalInterceptDomain(host)
}

// setHost records the name that m stands for, without port and "*.".
func (m *hostMention) setHost(host, port string) {
	host = strings.TrimRight(host, closingQuotes)
	host, m.wildcard = strings.CutPrefix(host, "*.")
	m.name, m.port = canonicalTargetHost(host), portOr(port, 0)
}

// extendNetwork takes the rest of a network or a range into the mention of its
// first address: "/24", "-10.0.0.20", "-20".
func (m *hostMention) extendNetwork(text string) {
	first, err := netip.ParseAddr(m.name)
	if err != nil || m.port != 0 {
		return
	}
	rest := text[m.end:]
	if isCIDRSuffix(rest, false) {
		n := 1
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if p, err := netip.ParsePrefix(m.name + rest[:n]); err == nil {
			last := p.Masked().Addr().AsSlice()
			for i := p.Bits(); i < len(last)*8; i++ {
				last[i/8] |= 1 << (7 - i%8)
			}
			m.first = p.Masked().Addr()
			m.last, _ = netip.AddrFromSlice(last)
			m.end += n
		}
		return
	}
	if r := reRangeEnd.FindStringSubmatch(rest); r != nil && first.Is4() {
		end := cmp.Or(r[1], m.name[:strings.LastIndexByte(m.name, '.')+1]+r[2])
		if last, err := netip.ParseAddr(end); err == nil && first.Compare(last) <= 0 {
			m.first, m.last = first, last
			m.end += len(r[0])
		}
	}
}

// ipv6Mentions finds the IPv6 addresses outside of URLs: "2001:db8::7",
// "[2001:db8::7]:8080".
func ipv6Mentions(text string) (h []hostMention) {
	for _, loc := range reIPv6Token.FindAllStringIndex(text, -1) {
		token := text[loc[0]:loc[1]]
		addr, err := netip.ParseAddr(token)
		if err != nil {
			token = strings.TrimRight(token, ".:") // the end of a sentence
			if addr, err = netip.ParseAddr(token); err != nil {
				continue
			}
		}
		m := hostMention{start: loc[0], end: loc[0] + len(token), host: addr.String()}
		port := ""
		if m.start > 0 && text[m.start-1] == '[' && strings.HasPrefix(text[m.end:], "]") {
			m.start--
			m.end++
			if rest, ok := strings.CutPrefix(text[m.end:], ":"); ok {
				n := 0
				for n < min(len(rest), 5) && rest[n] >= '0' && rest[n] <= '9' {
					n++
				}
				if port = rest[:n]; n > 0 {
					m.end += 1 + n
				}
			}
		}
		m.setHost(addr.String(), port)
		h = append(h, m)
	}
	return h
}

// namedMentions finds the given hosts in text, whatever they look like.
func namedMentions(text string, hosts []string) (h []hostMention) {
	if len(hosts) == 0 {
		return nil
	}
	for _, loc := range reNameToken.FindAllStringSubmatchIndex(text, -1) {
		m := hostMention{start: loc[0], end: loc[1], host: strings.ToLower(text[loc[0]:loc[1]])}
		port := ""
		if loc[4] >= 0 {
			port = text[loc[4]:loc[5]]
		}
		m.setHost(text[loc[2]:loc[3]], port)
		if slices.Contains(hosts, m.name) {
			h = append(h, m)
		}
	}
	return h
}

// exclusions are the hosts, networks and pages that a text excludes.
type exclusions struct {
	byName map[string][]hostMention
	nets   []hostMention
}

func (h hostMentions) exclusions() exclusions {
	x := exclusions{byName: map[string][]hostMention{}}
	for _, m := range h {
		switch {
		case m.excluded && m.last.IsValid():
			x.nets = append(x.nets, m)
		case m.excluded || m.listed && m.page != nil:
			x.byName[m.name] = append(x.byName[m.name], m)
		}
	}
	return x
}

// matches reports whether the text excludes the host and port of c, or page on
// it if that is not nil. "*.example.com" excludes the hosts below example.com,
// also one that the text names elsewhere: then the text contradicts itself.
//
// unnamed marks a target that only an allow rule names. Nothing in the text
// speaks for it, so doubt counts against it: "example.com" then excludes its
// subdomains too, "*.example.com" example.com itself, and "all other
// *.example.com" every host.
func (x exclusions) matches(c seedTarget, page *url.URL, unnamed bool) bool {
	if len(x.byName)+len(x.nets) == 0 {
		return false
	}
	host := canonicalTargetHost(c.host)
	covers := func(m hostMention) bool {
		return (m.port == 0 || m.port == c.port) && (m.excluded || page != nil && coversPage(m.page, page))
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if slices.ContainsFunc(x.nets, func(m hostMention) bool {
			return covers(m) && m.first.Compare(addr) <= 0 && addr.Compare(m.last) <= 0
		}) {
			return true
		}
	}
	if slices.ContainsFunc(x.byName[host], func(m hostMention) bool { return covers(m) && (!m.wildcard || unnamed) }) {
		return true
	}
	if len(host) > 253 { // not a DNS name; keeps the walk below short
		return false
	}
	for _, parent, more := strings.Cut(host, "."); more; _, parent, more = strings.Cut(parent, ".") {
		if slices.ContainsFunc(x.byName[parent], func(m hostMention) bool {
			return covers(m) && (unnamed || m.wildcard && !m.others)
		}) {
			return true
		}
	}
	return false
}

// coversPage reports whether page is the excluded one or below it. An excluded
// page with a query is only that one.
func coversPage(excluded, page *url.URL) bool {
	clean := func(u *url.URL) string { return strings.ToLower(path.Clean("/" + u.Path)) }
	e, p := clean(excluded), clean(page)
	if excluded.RawQuery != "" {
		return e == p && excluded.RawQuery == page.RawQuery
	}
	return e != "/" && (e == p || strings.HasPrefix(p, e+"/"))
}

// excludesRule reports whether the text contradicts an allow rule that names c.
// offered are the targets of the text.
func (h hostMentions) excludesRule(c seedTarget, offered []seedTarget) bool {
	host := canonicalTargetHost(c.host)
	unnamed := !slices.ContainsFunc(offered, func(o seedTarget) bool { return canonicalTargetHost(o.host) == host })
	page, err := url.Parse(c.url)
	if err != nil || c.url == "" {
		page = nil
	}
	if h.exclusions().matches(c, page, unnamed) {
		return true
	}
	// "Target a.example.com; do not use the docs at docs.example.org" passes
	// docs.example.org over.
	named, negated := false, true
	for _, m := range h {
		if m.name == host {
			named, negated = true, negated && m.negated
		}
	}
	return unnamed && named && negated && len(offered) > 0
}

// pageOf returns the path and query of a bare name ("example.com/admin?x=1").
func pageOf(suffix string) *url.URL {
	if u, err := url.Parse(suffix); err == nil && strings.Trim(u.Path, "/") != "" {
		return u
	}
	return nil
}

// seedTargetOf is the seedTarget of an http(s) URL.
func seedTargetOf(u *url.URL) seedTarget {
	scheme := strings.ToLower(u.Scheme)
	port, _ := strconv.Atoi(u.Port())
	return seedTarget{scheme, strings.ToLower(u.Hostname()), cmp.Or(port, defaultPort(scheme)), u.String()}
}
