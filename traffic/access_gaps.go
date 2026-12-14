package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// accessGapMaxPerKind bounds the access gaps one scan reports per kind, so a
// wordlist run answered 403 on every path cannot crowd out the other signals.
const accessGapMaxPerKind = 10

// requestIdentity names who sent a recorded request without exposing a
// credential. A request with an Authorization or X-API-Key header is "id-" plus
// 8 hex digits of a hash of them; one with only a session cookie is "cookie-"
// plus the same of the cookie; anything else is "anon". Equal labels mean equal
// credential values, not equal users: a refreshed token is a new label.
func requestIdentity(reqHeaders []HARHeader) string {
	var tokens, cookies []string
	for _, h := range reqHeaders {
		switch name := strings.ToLower(strings.TrimSpace(h.Name)); name {
		case "authorization", "x-api-key":
			if v := strings.TrimSpace(h.Value); v != "" {
				tokens = append(tokens, name+":"+v)
			}
		case "cookie":
			for _, part := range strings.Split(h.Value, ";") {
				if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && v != "" && isSessionCookieName(k) {
					cookies = append(cookies, k+"="+v)
				}
			}
		}
	}
	prefix, creds := "id-", tokens
	if len(tokens) == 0 {
		prefix, creds = "cookie-", cookies
	}
	if len(creds) == 0 {
		return "anon"
	}
	sort.Strings(creds)
	sum := sha256.Sum256([]byte(strings.Join(creds, "\n")))
	return prefix + hex.EncodeToString(sum[:4])
}

// accessSeen is how one route answered one identity in the scanned window.
type accessSeen struct {
	allowed, refused bool
	sample           string
}

type accessRoute struct {
	host, method, tmpl string
	count              int
	dynamic            bool // at least one 2xx answer was not a static asset
	seen               map[string]accessSeen
}

// accessObserver builds, from the scanned exchanges alone, which identities
// requested each route and how the route answered them.
type accessObserver struct {
	routes map[string]*accessRoute
	// host -> identities that sent an Authorization or X-API-Key header. Only
	// these found a lead: a session cookie is also set before any login, so a
	// cookie-only request may be an anonymous visitor.
	credentialed map[string]map[string]bool
}

func newAccessObserver() *accessObserver {
	return &accessObserver{routes: map[string]*accessRoute{}, credentialed: map[string]map[string]bool{}}
}

func (o *accessObserver) observe(host, method, tmpl, id string, status int, mime string, reqHeaders []HARHeader) {
	ident := requestIdentity(reqHeaders)
	if strings.HasPrefix(ident, "id-") {
		if o.credentialed[host] == nil {
			o.credentialed[host] = map[string]bool{}
		}
		o.credentialed[host][ident] = true
	}
	key := host + "|" + method + "|" + tmpl
	r := o.routes[key]
	if r == nil {
		r = &accessRoute{host: host, method: method, tmpl: tmpl, seen: map[string]accessSeen{}}
		o.routes[key] = r
	}
	r.count++
	s := r.seen[ident]
	switch {
	case status >= 200 && status < 300:
		if !s.allowed {
			s.allowed, s.sample = true, id
		}
		if !isBinarySignalMIME(mime) && mime != "text/css" && !strings.Contains(mime, "javascript") {
			r.dynamic = true
		}
	case status == 401 || status == 403:
		if !s.allowed && !s.refused {
			s.sample = id
		}
		s.refused = true
	}
	r.seen[ident] = s
}

// gaps returns the routes whose access control the recorded traffic leaves
// untested. They are leads, not verdicts: nothing here shows a route is open.
func (o *accessObserver) gaps() []PassiveSignal {
	var refusedOnly, single []PassiveSignal
	for _, r := range o.routes {
		var allowed, refused []string
		for ident, s := range r.seen {
			switch {
			case s.allowed:
				allowed = append(allowed, ident)
			case s.refused:
				refused = append(refused, ident)
			}
		}
		sort.Strings(refused)
		sig := PassiveSignal{Kind: "access_gap", Severity: "medium", Host: r.host, Method: r.method, Template: r.tmpl, Count: r.count}
		switch {
		case len(allowed) == 0 && len(refused) > 0:
			// A refusal only rules out the identities that were refused.
			untried := 0
			for ident := range o.credentialed[r.host] {
				if _, ok := r.seen[ident]; !ok {
					untried++
				}
			}
			if untried == 0 {
				continue
			}
			who := refused[0]
			if len(refused) > 1 {
				who = fmt.Sprintf("%s and %d more", who, len(refused)-1)
			}
			plural := "identities"
			if untried == 1 {
				plural = "identity"
			}
			sig.Context = "refused_only"
			sig.Detail = fmt.Sprintf("answered 401/403 to %s; %d other recorded %s never requested this route", who, untried, plural)
			sig.SampleID = r.seen[refused[0]].sample
			refusedOnly = append(refusedOnly, sig)
		case len(allowed) == 1 && strings.HasPrefix(allowed[0], "id-") && r.dynamic && isObjectTemplate(r.tmpl) && !o.otherTokenTried(r, allowed[0]):
			sig.Context = "single_identity"
			sig.Detail = "object route answered 2xx to " + allowed[0] + " only; no other authenticated identity requested it"
			sig.SampleID = r.seen[allowed[0]].sample
			single = append(single, sig)
		}
	}
	out := append(capAccessGaps(refusedOnly), capAccessGaps(single)...)
	for i := range out {
		out[i].Key = out[i].Kind + "|" + out[i].Host + "|" + out[i].Method + "|" + out[i].Template + "||" + out[i].Context
	}
	return out
}

// otherTokenTried reports whether an identity with header credentials other
// than owner requested the route, whatever the answer.
func (o *accessObserver) otherTokenTried(r *accessRoute, owner string) bool {
	for ident := range r.seen {
		if ident != owner && strings.HasPrefix(ident, "id-") {
			return true
		}
	}
	return false
}

// isObjectTemplate reports whether a URL template addresses one object by an
// identifier (a segment TemplatePath collapsed).
func isObjectTemplate(tmpl string) bool {
	for _, marker := range []string{"{id}", "{uuid}", "{hex}", "{token}"} {
		if strings.Contains(tmpl, marker) {
			return true
		}
	}
	return false
}

func capAccessGaps(gaps []PassiveSignal) []PassiveSignal {
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].Count != gaps[j].Count {
			return gaps[i].Count > gaps[j].Count
		}
		if gaps[i].Template != gaps[j].Template {
			return gaps[i].Template < gaps[j].Template
		}
		if gaps[i].Method != gaps[j].Method {
			return gaps[i].Method < gaps[j].Method
		}
		return gaps[i].Host < gaps[j].Host
	})
	if len(gaps) > accessGapMaxPerKind {
		gaps = gaps[:accessGapMaxPerKind]
	}
	return gaps
}
