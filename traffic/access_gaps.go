package traffic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	// accessGapMaxPerKind bounds the access gaps one scan reports per kind, so a
	// wordlist run answered 403 on every path cannot crowd out the other signals.
	accessGapMaxPerKind = 10
	// accessMaxLoginBody bounds the request bodies read for a login name.
	accessMaxLoginBody = 8 << 10
	// accessMaxIssuedTokens bounds the tokens read from one login answer.
	accessMaxIssuedTokens = 16
)

var (
	// Path words of a login form and of a logout. A redirect to a login form
	// is a refusal.
	accessLoginWords  = []string{"login", "logon", "signin", "sign-in", "sign_in"}
	accessLogoutWords = []string{"logout", "logoff", "signout", "sign-out", "sign_out"}
	// A login answered by a redirect whose query holds one of these was refused.
	accessErrorWords = []string{"error", "fail", "invalid", "incorrect", "denied", "wrong"}
	// Fields of a login request, the name fields in order of preference.
	loginNameFields     = []string{"username", "email", "login", "user", "uname", "user_name", "userid", "account", "identifier", "name"}
	loginPasswordFields = []string{"password", "passwd", "pass", "pwd"}
	plainLoginNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,63}$`)
)

// An identity names who sent a recorded request without exposing a credential:
//
//   - "anon": no credential.
//   - an account name: the name field of a login the server accepted, for the
//     session and the tokens that login handed out. A name that is not a plain
//     word is "id-" plus a hash.
//   - "id-" plus a hash: a token (an Authorization or X-API-Key header, or a
//     session cookie that is a JWT) that no recorded login explains.
//   - "cookie-" plus a hash: a session cookie that no recorded login explains.
//
// isAccountIdentity reports whether an identity stands for an account. Only
// these found a lead: a session cookie is also set before any login, so one
// that no login explains may be an anonymous visitor.
func isAccountIdentity(ident string) bool {
	return ident != "anon" && !strings.HasPrefix(ident, "cookie-")
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func hasAccessWord(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// tokenKey keys the tokens a request sends. A JWT is keyed by its subject, so
// a renewed token is the same identity; any other token is keyed by value.
func tokenKey(values []string) string {
	sort.Strings(values)
	for _, v := range values {
		if sub := jwtSubject(v); sub != "" {
			return "jwt:" + sub
		}
	}
	return "raw:" + strings.Join(values, "\n")
}

// jwtSubject returns the subject claim of a JWT, "" for anything else. It is
// read without checking the signature: a forged token is filed under the
// subject it claims.
func jwtSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub any `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	switch sub := claims.Sub.(type) {
	case string:
		return strings.TrimSpace(sub)
	case float64:
		return strconv.FormatFloat(sub, 'f', -1, 64)
	}
	return ""
}

// jwtCookies returns the values of the session cookies that are a JWT with a
// subject. Such a cookie is a token, whatever carries it.
func jwtCookies(cookies []string) []string {
	var out []string
	for _, c := range cookies {
		if _, value, _ := strings.Cut(c, "="); jwtSubject(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

// loginName returns the account name a login request sends: the name field
// that travels with a password field in a form or JSON body.
func loginName(reqCT string, body []byte) string {
	var doc any
	switch {
	case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		form := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(vals)) {
			field := k
			// user[email] is the field email.
			if i := strings.LastIndex(k, "["); i >= 0 && strings.HasSuffix(k, "]") {
				field = k[i+1 : len(k)-1]
			}
			form[field] = vals[k][0]
		}
		doc = form
	case strings.Contains(reqCT, "json"):
		if json.Unmarshal(body, &doc) != nil {
			return ""
		}
	}
	return loginNameIn(doc, 0)
}

func loginNameIn(v any, depth int) string {
	obj, ok := v.(map[string]any)
	if !ok || depth > 2 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(obj))
	fields := map[string]string{}
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(s)
		}
	}
	for _, p := range loginPasswordFields {
		if fields[p] == "" {
			continue
		}
		for _, n := range loginNameFields {
			if fields[n] != "" {
				return fields[n]
			}
		}
	}
	for _, k := range keys {
		if name := loginNameIn(obj[k], depth+1); name != "" {
			return name
		}
	}
	return ""
}

// loginLabel turns a login name into an identity. Only a plain name is shown;
// anything else, which may be a payload, is "id-" plus a hash.
func loginLabel(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case name == "":
		return ""
	case plainLoginNameRe.MatchString(name) && isAccountIdentity(name) && !strings.HasPrefix(name, "id-"):
		return name
	}
	return "id-" + shortHash("login\n"+name)
}

// issuedTokens returns the strings of a JSON login answer that can be a token:
// long and without a space. One that a later request sends as its credential
// belongs to that login.
func issuedTokens(body string) []string {
	var doc any
	if json.Unmarshal([]byte(body), &doc) != nil {
		return nil
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		switch t := v.(type) {
		case string:
			if len(out) < accessMaxIssuedTokens && len(t) >= 16 && !strings.ContainsAny(t, " \t\r\n") {
				out = append(out, t)
			}
		case map[string]any:
			if depth < 3 {
				for _, k := range slices.Sorted(maps.Keys(t)) {
					walk(t[k], depth+1)
				}
			}
		}
	}
	walk(doc, 0)
	return out
}

func appendSessionCookie(dst []string, pair string) []string {
	name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if ok && value != "" && isSessionCookieName(name) {
		dst = append(dst, name+"="+value)
	}
	return dst
}

// accessExchange is what the access replay keeps of one scanned exchange.
type accessExchange struct {
	host, method, tmpl, id string
	status                 int
	static                 bool     // the answer is a static asset
	refused                bool     // 401, 403 or a redirect to a login form
	token                  string   // key of the tokens sent, "" without any
	cookies                []string // session cookies sent, as name=value
	set                    []string // session cookies the answer sets
	login                  string   // account a login request names, "" for any other request
	handed                 []string // keys of the tokens the answer to a login request hands out
	away                   bool     // the answer redirects to another page that is not a login form
	loginPath, logout      bool     // the request path is a login form, a logout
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
	// The scanned exchanges, newest first. Who a session cookie belongs to
	// depends on what came before it, so gaps replays them oldest first.
	exchanges []accessExchange
	// host and token key -> account named by the login that handed out the token.
	issued map[string]string
	routes map[string]*accessRoute
	// host -> account identities that sent a request.
	accounts map[string]map[string]bool
}

func newAccessObserver() *accessObserver {
	return &accessObserver{issued: map[string]string{}, routes: map[string]*accessRoute{}, accounts: map[string]map[string]bool{}}
}

func (o *accessObserver) observe(host, method, tmpl, id, rawURL string, status int, mime, reqCT string, reqHeaders, respHeaders []HARHeader, reqBody []byte, respText string) {
	x := accessExchange{host: host, method: method, tmpl: tmpl, id: id, status: status}
	x.static = isBinarySignalMIME(mime) || mime == "text/css" || strings.Contains(mime, "javascript")
	var tokens []string
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization", "x-api-key":
			// Without its scheme a token reads the same in either header.
			if f := strings.Fields(h.Value); len(f) > 0 {
				tokens = append(tokens, f[len(f)-1])
			}
		case "cookie":
			for _, pair := range strings.Split(h.Value, ";") {
				x.cookies = appendSessionCookie(x.cookies, pair)
			}
		}
	}
	sort.Strings(x.cookies)
	if tokens = append(tokens, jwtCookies(x.cookies)...); len(tokens) > 0 {
		x.token = tokenKey(tokens)
	}
	location := ""
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "set-cookie":
			pair, _, _ := strings.Cut(h.Value, ";")
			x.set = appendSessionCookie(x.set, pair)
		case "location":
			location = strings.TrimSpace(h.Value)
		}
	}
	toLogin := false
	if reqURL, err := url.Parse(rawURL); err == nil {
		path := strings.ToLower(reqURL.Path)
		x.loginPath = hasAccessWord(path, accessLoginWords)
		x.logout = hasAccessWord(path, accessLogoutWords)
		if loc, err := reqURL.Parse(location); err == nil && location != "" && status >= 300 && status < 400 {
			target := strings.ToLower(loc.Path)
			toLogin = hasAccessWord(target, accessLoginWords)
			x.away = !toLogin && strings.TrimSuffix(target, "/") != strings.TrimSuffix(path, "/") &&
				!hasAccessWord(strings.ToLower(loc.RawQuery), accessErrorWords)
		}
	}
	x.refused = status == 401 || status == 403 || (toLogin && !x.loginPath)
	if method == "POST" && len(reqBody) > 0 && len(reqBody) <= accessMaxLoginBody {
		x.login = loginLabel(loginName(reqCT, reqBody))
	}
	if x.login != "" && (x.away || status >= 200 && status < 300) {
		// A token is only handed out by a login the server accepted. One the
		// request came with is renewed, not handed out.
		for _, token := range append(issuedTokens(respText), jwtCookies(x.set)...) {
			if k := tokenKey([]string{token}); k != x.token {
				x.handed = append(x.handed, k)
			}
		}
	}
	o.exchanges = append(o.exchanges, x)
}

// sessionOwner returns who the session cookies of a request belong to. An
// account wins over a session that no login explains.
func sessionOwner(owner map[string]string, host string, cookies []string) string {
	ident := ""
	for _, c := range cookies {
		who, ok := owner[host+"\n"+c]
		if ok && isAccountIdentity(who) {
			return who
		}
		if ok && ident == "" {
			ident = who
		}
	}
	if ident == "" {
		ident = "cookie-" + shortHash(strings.Join(cookies, "\n"))
	}
	return ident
}

// replay walks the scanned exchanges oldest first, works out who sent each
// request and files how its route answered. It walks them twice, the first
// time only to learn which login handed out each token: a token whose subject
// a later login names then reads as that account from the start.
func (o *accessObserver) replay() {
	for pass := range 2 {
		owner := map[string]string{} // host and session cookie -> identity
		for i := len(o.exchanges) - 1; i >= 0; i-- {
			x := o.exchanges[i]
			ident, byCookie := "anon", false
			switch {
			case x.token != "":
				if ident = o.issued[x.host+"\n"+x.token]; ident == "" {
					ident = "id-" + shortHash(x.token)
				}
			case len(x.cookies) > 0:
				ident, byCookie = sessionOwner(owner, x.host, x.cookies), true
			}
			// A name and a password are a login, unless an account sends them
			// away from a login form: an administrator who creates a user is
			// not logging in.
			login := x.login != "" && (!isAccountIdentity(ident) || x.loginPath)
			if login && pass == 0 {
				// The latest login keeps a token.
				for _, k := range x.handed {
					o.issued[x.host+"\n"+k] = x.login
				}
			}
			switch {
			case login && x.away:
				// An accepted login: the session it sets, or the one it came
				// with when it sets none, is the account from here on.
				session := x.set
				if len(session) == 0 {
					session = x.cookies
				}
				for _, c := range session {
					owner[x.host+"\n"+c] = x.login
				}
			case x.logout:
				for _, c := range x.cookies {
					delete(owner, x.host+"\n"+c)
				}
			case byCookie:
				// A session cookie set on the way continues the session.
				for _, c := range x.set {
					owner[x.host+"\n"+c] = ident
				}
			}
			// The answer to a login or to a logout says nothing about who may
			// reach a route.
			if pass == 1 && !login && !x.logout {
				o.file(x, ident)
			}
		}
	}
}

func (o *accessObserver) file(x accessExchange, ident string) {
	if isAccountIdentity(ident) {
		if o.accounts[x.host] == nil {
			o.accounts[x.host] = map[string]bool{}
		}
		o.accounts[x.host][ident] = true
	}
	key := x.host + "|" + x.method + "|" + x.tmpl
	r := o.routes[key]
	if r == nil {
		r = &accessRoute{host: x.host, method: x.method, tmpl: x.tmpl, seen: map[string]accessSeen{}}
		o.routes[key] = r
	}
	r.count++
	s := r.seen[ident]
	switch {
	case x.status >= 200 && x.status < 300:
		// The replay runs oldest first: the newest answer is the sample.
		s.allowed, s.sample = true, x.id
		if !x.static {
			r.dynamic = true
		}
	case x.refused:
		if !s.allowed {
			s.sample = x.id
		}
		s.refused = true
	}
	r.seen[ident] = s
}

// gaps returns the routes whose access control the recorded traffic leaves
// untested. They are leads, not verdicts: nothing here shows a route is open.
func (o *accessObserver) gaps() []PassiveSignal {
	o.replay()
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
			var untried []string
			for ident := range o.accounts[r.host] {
				if _, ok := r.seen[ident]; !ok {
					untried = append(untried, ident)
				}
			}
			if len(untried) == 0 {
				continue
			}
			sort.Strings(untried)
			sig.Context = "refused_only"
			sig.Detail = cleanSignalDetail("refused (401, 403 or a redirect to a login form) to " + listIdentities(refused, 1) +
				"; never requested by " + listIdentities(untried, 3))
			sig.SampleID = r.seen[refused[0]].sample
			refusedOnly = append(refusedOnly, sig)
		case len(allowed) == 1 && isAccountIdentity(allowed[0]) && r.dynamic && isObjectTemplate(r.tmpl) && !otherAccountTried(r, allowed[0]):
			sig.Context = "single_identity"
			sig.Detail = cleanSignalDetail("object route answered 2xx to " + allowed[0] + " only; no other authenticated identity requested it")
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

// listIdentities names the first max identities and counts the rest.
func listIdentities(idents []string, max int) string {
	if len(idents) <= max {
		return strings.Join(idents, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(idents[:max], ", "), len(idents)-max)
}

// otherAccountTried reports whether an account other than owner requested the
// route, whatever the answer.
func otherAccountTried(r *accessRoute, owner string) bool {
	for ident := range r.seen {
		if ident != owner && isAccountIdentity(ident) {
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
