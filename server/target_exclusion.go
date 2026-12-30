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
	"unicode"
	"unicode/utf8"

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

// proseScripts are written without spaces, or with endings on a foreign name, so
// one of their letters next to a name does not belong to it: "ทดสอบexample.com".
var proseScripts = []*unicode.RangeTable{unicode.Thai, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Lao, unicode.Khmer, unicode.Myanmar}

func isProse(r rune) bool { return unicode.In(r, proseScripts...) }

func isIDNLetter(r rune) bool {
	return r >= utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsMark(r)) && !unicode.Is(unicode.Variation_Selector, r) // part of an emoji
}

// isItemLetter reports the Thai letter of a list item, "ก." in "ข้อ ก.example.com".
func isItemLetter(label string) bool {
	r, size := utf8.DecodeRuneInString(label)
	return size == len(label) && unicode.Is(unicode.Thai, r)
}

// findDomains is reDomain without the names that are only the ASCII part of a
// longer one: "cher.example" in "bücher.example".
func findDomains(text string) [][]int {
	return slices.DeleteFunc(reDomain.FindAllStringSubmatchIndex(text, -1), func(m []int) bool {
		before, after := text[:m[2]], text[m[3]:]
		label := strings.TrimRight(before[max(0, len(before)-8):], "-_")
		if up, ok := strings.CutSuffix(label, "."); ok { // a label of its own, in any script
			if r, size := utf8.DecodeLastRuneInString(up); isIDNLetter(r) && !(isItemLetter(up[len(up)-size:]) && !endsInWord(up[:len(up)-size])) {
				return true
			}
		} else if r, _ := utf8.DecodeLastRuneInString(label); isIDNLetter(r) && !isProse(r) {
			return true
		}
		r, _ := utf8.DecodeRuneInString(strings.TrimPrefix(after, "."))
		return isIDNLetter(r) && !isProse(r)
	})
}

func endsInWord(text string) bool {
	r, _ := utf8.DecodeLastRuneInString(text)
	return unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r) || r == '-' || r == '.'
}

// idnMentions finds the bare names with letters outside of ASCII.
func idnMentions(text string) (h []hostMention) {
	for _, loc := range reNameToken.FindAllStringSubmatchIndex(text, -1) {
		start, end := loc[2], loc[3]
		name := text[start:end]
		first, last := strings.IndexByte(name, '.'), strings.LastIndexByte(name, '.')
		if first < 0 || strings.IndexFunc(name, isIDNLetter) < 0 {
			continue
		}
		if isItemLetter(name[:first]) {
			start, name = start+first+1, name[first+1:]
			first = strings.IndexByte(name, '.')
			if first < 0 {
				continue
			}
			last = strings.LastIndexByte(name, '.')
		}
		// Words written up to the name: "ทดสอบbücher.example".
		if n := len(name[:first]) - len(strings.TrimLeftFunc(name[:first], isProse)); n < first {
			start += n
		}
		if tld := name[last+1:]; strings.TrimRightFunc(tld, isProse) != "" {
			end -= len(tld) - len(strings.TrimRightFunc(tld, isProse))
		}
		m := hostMention{start: start, end: end, host: strings.ToLower(text[start:end]), idn: true}
		port := ""
		if loc[4] >= 0 && end == loc[3] {
			port, m.end = text[loc[4]:loc[5]], loc[1]
		}
		m.setHost(text[start:end], port)
		if strings.IndexFunc(m.host, isIDNLetter) >= 0 && hasWebDomainTLD(m.name) {
			h = append(h, m)
		}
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

// exclusions are the hosts, networks and pages that a text excludes. They are
// looked up, not searched: a long text can exclude many pages of one host.
type exclusions struct {
	hosts map[excludedName]bool
	pages map[excludedName]*excludedPages
	nets  []hostMention
}

type excludedName struct {
	name             string
	port             int
	wildcard, others bool
}

type excludedPages struct {
	paths   []string        // sorted, each with a "/" at its end and none below another
	queries map[string]bool // path and query of single pages
}

func (h hostMentions) exclusions() exclusions {
	x := exclusions{hosts: map[excludedName]bool{}, pages: map[excludedName]*excludedPages{}}
	for _, m := range h {
		key := excludedName{m.name, m.port, m.wildcard, m.others}
		switch {
		case m.excluded && m.last.IsValid():
			x.nets = append(x.nets, m)
		case m.excluded:
			x.hosts[key] = true
		case m.listed && m.page != nil:
			p := x.pages[key]
			if p == nil {
				p = &excludedPages{queries: map[string]bool{}}
				x.pages[key] = p
			}
			switch dir := pagePath(m.page); {
			case m.page.RawQuery != "":
				p.queries[dir+"?"+m.page.RawQuery] = true
			case dir != "/":
				p.paths = append(p.paths, dir)
			}
		}
	}
	for _, p := range x.pages {
		slices.Sort(p.paths)
		above := ""
		p.paths = slices.DeleteFunc(p.paths, func(dir string) bool {
			if above != "" && strings.HasPrefix(dir, above) {
				return true
			}
			above = dir
			return false
		})
	}
	return x
}

// cover reports whether page is an excluded one or below it. An excluded page
// with a query is only that one.
func (p *excludedPages) cover(page *url.URL) bool {
	dir := pagePath(page)
	if p.queries[dir+"?"+page.RawQuery] {
		return true
	}
	i, exact := slices.BinarySearch(p.paths, dir)
	return exact || i > 0 && strings.HasPrefix(dir, p.paths[i-1])
}

// pagePath is the cleaned path of u with a "/" at its end.
func pagePath(u *url.URL) string {
	return strings.TrimSuffix(path.Clean("/"+u.Path), "/") + "/"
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
	if len(x.hosts)+len(x.pages)+len(x.nets) == 0 {
		return false
	}
	host := canonicalTargetHost(c.host)
	covered := func(name string, wildcard, others bool) bool {
		for _, port := range []int{0, c.port} {
			key := excludedName{name, port, wildcard, others}
			if x.hosts[key] || page != nil && x.pages[key] != nil && x.pages[key].cover(page) {
				return true
			}
		}
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if slices.ContainsFunc(x.nets, func(m hostMention) bool {
			return (m.port == 0 || m.port == c.port) && m.first.Compare(addr) <= 0 && addr.Compare(m.last) <= 0
		}) {
			return true
		}
	}
	if covered(host, false, false) || covered(host, false, true) || unnamed && (covered(host, true, false) || covered(host, true, true)) {
		return true
	}
	if len(host) > 253 { // not a DNS name; keeps the walk below short
		return false
	}
	for _, parent, more := strings.Cut(host, "."); more; _, parent, more = strings.Cut(parent, ".") {
		if covered(parent, true, false) || unnamed && (covered(parent, true, true) || covered(parent, false, false) || covered(parent, false, true)) {
			return true
		}
	}
	return false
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
	named, negated, doubtful, doubt := false, true, true, h.doubt()
	for _, m := range h {
		if m.name == host {
			if m.unclear {
				return true
			}
			named, negated, doubtful = true, negated && m.negated, doubtful && doubt(m)
		}
	}
	return named && doubtful || unnamed && named && negated && len(offered) > 0
}

// pageOf returns the path and query of a bare name ("example.com/admin?x=1").
func pageOf(suffix string) *url.URL {
	if u, err := url.Parse(suffix); err == nil && hasPage(u) {
		return u
	}
	return nil
}

// hasPage reports whether u names a page and not only its host. A query alone does
// not: "exclude https://example.com/?q=1" excludes the host.
func hasPage(u *url.URL) bool {
	return strings.Trim(u.Path, "/") != ""
}

// barePath returns the path that after, the text behind m, starts with when m is
// a bare name. A URL has its path in the mention.
func barePath(m *hostMention, after string) string {
	if m.page != nil && m.page.Host != "" {
		return ""
	}
	return extractURLPathSuffix(after)
}

// seedTargetOf is the seedTarget of an http(s) URL.
func seedTargetOf(u *url.URL) seedTarget {
	scheme := strings.ToLower(u.Scheme)
	port, _ := strconv.Atoi(u.Port())
	return seedTarget{scheme, strings.ToLower(u.Hostname()), cmp.Or(port, defaultPort(scheme)), u.String()}
}
