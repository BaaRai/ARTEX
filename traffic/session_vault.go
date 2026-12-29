package traffic

import (
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxVaultSessions          = 16
	maxVaultSitesPerSession   = 64
	maxVaultCookiesPerSession = 256
	maxVaultTokensPerSession  = 64
	maxVaultRedactionValues   = 5000
	vaultRedactedPlaceholder  = "[hidden]"
	maxVaultHostLen           = 253
)

var (
	// ErrSessionNotFound is returned when no live browser session matches the label.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionScopeMismatch is returned when a target URL host is not covered by the session's allowed sites.
	ErrSessionScopeMismatch = errors.New("url host is outside session scope")
	// ErrSessionEmpty is returned when a session has no matching cookies or token headers for the target URL.
	ErrSessionEmpty = errors.New("no session credentials matched url")

	vaultLabelRe      = regexp.MustCompile(`^[a-z0-9_-]{1,24}$`)
	vaultHeaderNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	vaultSecretNameRe = regexp.MustCompile(`(?i)sess|sid|token|auth|jwt|csrf|xsrf|secret|remember|refresh|sso|passwd|password|api[-_]?key`)
)

// SessionCookie is one browser cookie stored in RAM for blind AuthMatrix replay.
type SessionCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"httpOnly"`
	HostOnly bool    `json:"hostOnly"`
	Expires  float64 `json:"expires"`
}

// SessionToken is one host-scoped credential header captured from a browser jar.
type SessionToken struct {
	Host  string `json:"host"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SessionUpsert is the request payload used to create or replace a RAM-only session jar.
type SessionUpsert struct {
	Label   string          `json:"label"`
	Jar     string          `json:"jar"`
	Sites   []string        `json:"sites"`
	Cookies []SessionCookie `json:"cookies"`
	Tokens  []SessionToken  `json:"tokens"`
}

// SessionSummary describes a live browser session without exposing any secret values.
type SessionSummary struct {
	Label        string    `json:"label"`
	Jar          string    `json:"jar"`
	Sites        []string  `json:"sites"`
	CookieCount  int       `json:"cookie_count"`
	TokenHeaders []string  `json:"token_headers"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type storedSession struct {
	label        string
	jar          string
	sites        []string
	cookies      []SessionCookie
	tokens       []SessionToken
	tokenHeaders []string
	updatedAt    time.Time
}

func (s *storedSession) summary() SessionSummary {
	sites := make([]string, len(s.sites))
	copy(sites, s.sites)
	tokenHeaders := make([]string, len(s.tokenHeaders))
	copy(tokenHeaders, s.tokenHeaders)
	return SessionSummary{
		Label:        s.label,
		Jar:          s.jar,
		Sites:        sites,
		CookieCount:  len(s.cookies),
		TokenHeaders: tokenHeaders,
		UpdatedAt:    s.updatedAt,
	}
}

// SessionVault holds live multi-account browser session jars exclusively in RAM
// and maintains a bounded redaction dictionary so blind replay exchanges never
// persist live cookies or token values to disk.
type SessionVault struct {
	mu                sync.RWMutex
	sessions          map[string]*storedSession
	redactionMap      map[string]*list.Element
	redactionLRU      *list.List
	knownTokenHeaders map[string]struct{}
	replacer          *strings.Replacer
	clock             func() time.Time
}

// NewSessionVault constructs an empty RAM-only session vault.
func NewSessionVault() *SessionVault {
	return &SessionVault{
		sessions:          make(map[string]*storedSession),
		redactionMap:      make(map[string]*list.Element),
		redactionLRU:      list.New(),
		knownTokenHeaders: make(map[string]struct{}),
		clock:             time.Now,
	}
}

func (v *SessionVault) now() time.Time {
	if v != nil && v.clock != nil {
		return v.clock()
	}
	return time.Now()
}

// NormalizeSessionSite validates and normalizes one allowed site pattern
// (exact hostname/IP or leading wildcard *.domain.tld with at least one dot
// after *.). Rejects ports, paths, userinfo, whitespace, and invalid wildcards.
func NormalizeSessionSite(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("empty site")
	}
	if hasForbiddenHostChars(s) {
		return "", fmt.Errorf("invalid site %q", raw)
	}
	if strings.HasPrefix(s, "*.") {
		rest := s[2:]
		if strings.Contains(rest, "*") || strings.Contains(rest, ":") || strings.ContainsAny(rest, "[]") {
			return "", fmt.Errorf("invalid wildcard site %q", raw)
		}
		base, err := normalizeDNSName(rest)
		if err != nil || !strings.Contains(base, ".") {
			return "", fmt.Errorf("wildcard site %q requires a multi-label domain after '*.'", raw)
		}
		if _, err := netip.ParseAddr(base); err == nil {
			return "", fmt.Errorf("wildcard site %q cannot match an IP address", raw)
		}
		return "*." + base, nil
	}
	if strings.Contains(s, "*") {
		return "", fmt.Errorf("wildcard is only allowed as a leading '*.' prefix in %q", raw)
	}
	host, err := NormalizeSessionHost(s)
	if err != nil {
		return "", fmt.Errorf("invalid site %q: %w", raw, err)
	}
	return host, nil
}

// NormalizeSessionHost validates and normalizes an exact hostname or IP literal
// (without port, path, userinfo, or wildcard).
func NormalizeSessionHost(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || hasForbiddenHostChars(s) || strings.Contains(s, "*") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return "", fmt.Errorf("invalid bracketed host %q", raw)
		}
		inner := s[1 : len(s)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", fmt.Errorf("invalid IPv6 host %q", raw)
		}
		return addr.Unmap().String(), nil
	}
	if strings.ContainsAny(s, "[]") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	if strings.Contains(s, ":") {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", fmt.Errorf("host %q must not include a port", raw)
		}
		return addr.Unmap().String(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("invalid IP host %q", raw)
		}
		return addr.Unmap().String(), nil
	}
	return normalizeDNSName(s)
}

func hasForbiddenHostChars(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return true
		}
		switch r {
		case '/', '\\', '@', '?', '#', '%', ',', ';':
			return true
		}
	}
	return false
}

func normalizeDNSName(s string) (string, error) {
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > maxVaultHostLen || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", errors.New("malformed hostname")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid hostname label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label boundary")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	return s, nil
}

// HostMatchesSite reports whether normalized host matches one normalized site
// pattern (exact match, or subdomain match for *.domain.tld).
func HostMatchesSite(host, site string) bool {
	h, err := NormalizeSessionHost(host)
	if err != nil || site == "" {
		return false
	}
	if strings.HasPrefix(site, "*.") {
		if isVaultIP(h) {
			return false
		}
		suffix := site[1:] // ".domain.tld"
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return h == site
}

// HostMatchesSites reports whether host is covered by any pattern in sites.
func HostMatchesSites(host string, sites []string) bool {
	h, err := NormalizeSessionHost(host)
	if err != nil {
		return false
	}
	for _, site := range sites {
		if HostMatchesSite(h, site) {
			return true
		}
	}
	return false
}

func isVaultIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func cookieDomainCompatibleWithSites(bareDomain string, hostOnly bool, sites []string) bool {
	if hostOnly {
		return HostMatchesSites(bareDomain, sites)
	}
	if HostMatchesSites(bareDomain, sites) {
		return true
	}
	if isVaultIP(bareDomain) {
		return false
	}
	// A domain cookie for a parent domain (e.g. .example.com) applies to sites
	// under that suffix (e.g. app.example.com or *.api.example.com), provided
	// the parent domain is not a bare TLD without a dot.
	if !strings.Contains(bareDomain, ".") {
		return false
	}
	suffix := "." + bareDomain
	for _, site := range sites {
		if strings.HasPrefix(site, "*.") {
			base := site[2:]
			if base == bareDomain || strings.HasSuffix(base, suffix) {
				return true
			}
			continue
		}
		if !isVaultIP(site) && (site == bareDomain || strings.HasSuffix(site, suffix)) {
			return true
		}
	}
	return false
}

func validateSessionLabel(raw string) (string, error) {
	label := strings.ToLower(strings.TrimSpace(raw))
	if !vaultLabelRe.MatchString(label) {
		return "", errors.New("label must match ^[a-z0-9_-]{1,24}$")
	}
	switch label {
	case "anon", "signed_out", "signed-out":
		return "", fmt.Errorf("label %q is reserved", label)
	}
	return label, nil
}

func validateCookieName(name string) error {
	if name == "" {
		return errors.New("cookie name must not be empty")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f || r == ';' || r == '=' || r == '\r' || r == '\n' || r == 0 {
			return fmt.Errorf("invalid cookie name %q", name)
		}
	}
	return nil
}

// Upsert validates and stores a live browser session in RAM, updating the
// bounded redaction dictionary with any secret cookie or token values.
func (v *SessionVault) Upsert(in SessionUpsert) (SessionSummary, error) {
	if v == nil {
		return SessionSummary{}, errors.New("session vault unavailable")
	}
	label, err := validateSessionLabel(in.Label)
	if err != nil {
		return SessionSummary{}, err
	}
	jar := strings.ToLower(strings.TrimSpace(in.Jar))
	if jar != "normal" && jar != "incognito" {
		return SessionSummary{}, errors.New(`jar must be "normal" or "incognito"`)
	}
	if len(in.Sites) == 0 || len(in.Sites) > maxVaultSitesPerSession {
		return SessionSummary{}, fmt.Errorf("sites must contain 1 to %d entries", maxVaultSitesPerSession)
	}
	sites := make([]string, 0, len(in.Sites))
	seenSites := make(map[string]struct{}, len(in.Sites))
	for _, rawSite := range in.Sites {
		norm, err := NormalizeSessionSite(rawSite)
		if err != nil {
			return SessionSummary{}, err
		}
		if _, dup := seenSites[norm]; !dup {
			seenSites[norm] = struct{}{}
			sites = append(sites, norm)
		}
	}
	if len(sites) == 0 || len(sites) > maxVaultSitesPerSession {
		return SessionSummary{}, fmt.Errorf("sites must contain 1 to %d entries", maxVaultSitesPerSession)
	}

	if len(in.Cookies) > maxVaultCookiesPerSession {
		return SessionSummary{}, fmt.Errorf("too many cookies: max %d", maxVaultCookiesPerSession)
	}
	type cookieKey struct {
		name, domain, path string
		hostOnly           bool
	}
	cookieIndex := make(map[cookieKey]int, len(in.Cookies))
	cookies := make([]SessionCookie, 0, len(in.Cookies))
	for _, c := range in.Cookies {
		if err := validateCookieName(c.Name); err != nil {
			return SessionSummary{}, err
		}
		if strings.ContainsAny(c.Value, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid value", c.Name)
		}
		if math.IsNaN(c.Expires) || math.IsInf(c.Expires, 0) || c.Expires < 0 {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid expires", c.Name)
		}
		rawDomain := strings.TrimSpace(c.Domain)
		bareRaw := strings.TrimPrefix(rawDomain, ".")
		bareDomain, err := NormalizeSessionHost(bareRaw)
		if err != nil {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid domain %q", c.Name, c.Domain)
		}
		if !cookieDomainCompatibleWithSites(bareDomain, c.HostOnly, sites) {
			return SessionSummary{}, fmt.Errorf("cookie %q domain %q is outside session sites", c.Name, c.Domain)
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("cookie %q has invalid path %q", c.Name, c.Path)
		}
		storedDomain := bareDomain
		if !c.HostOnly {
			storedDomain = "." + bareDomain
		}
		normCookie := SessionCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   storedDomain,
			Path:     path,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
			HostOnly: c.HostOnly,
			Expires:  c.Expires,
		}
		key := cookieKey{name: normCookie.Name, domain: normCookie.Domain, path: normCookie.Path, hostOnly: normCookie.HostOnly}
		if idx, exists := cookieIndex[key]; exists {
			cookies[idx] = normCookie
		} else {
			cookieIndex[key] = len(cookies)
			cookies = append(cookies, normCookie)
		}
	}

	if len(in.Tokens) > maxVaultTokensPerSession {
		return SessionSummary{}, fmt.Errorf("too many tokens: max %d", maxVaultTokensPerSession)
	}
	type tokenKey struct {
		host, lowerName string
	}
	tokenIndex := make(map[tokenKey]int, len(in.Tokens))
	tokens := make([]SessionToken, 0, len(in.Tokens))
	tokenHeaderSet := make(map[string]struct{}, len(in.Tokens))
	for _, tok := range in.Tokens {
		host, err := NormalizeSessionHost(tok.Host)
		if err != nil {
			return SessionSummary{}, fmt.Errorf("token has invalid host %q", tok.Host)
		}
		if !HostMatchesSites(host, sites) {
			return SessionSummary{}, fmt.Errorf("token host %q is outside session sites", tok.Host)
		}
		name := strings.TrimSpace(tok.Name)
		if !vaultHeaderNameRe.MatchString(name) {
			return SessionSummary{}, fmt.Errorf("token has invalid header name %q", tok.Name)
		}
		lowerName := strings.ToLower(name)
		if lowerName == "cookie" || lowerName == "set-cookie" {
			return SessionSummary{}, fmt.Errorf("token header %q is not allowed; use cookies instead", name)
		}
		if strings.TrimSpace(tok.Value) == "" || strings.ContainsAny(tok.Value, "\r\n\x00") {
			return SessionSummary{}, fmt.Errorf("token header %q has invalid value", name)
		}
		creds, _ := SplitAccessHeaders([]HARHeader{{Name: name, Value: tok.Value}})
		if len(creds) != 1 {
			return SessionSummary{}, fmt.Errorf("token header %q is not a credential header", name)
		}
		normTok := SessionToken{Host: host, Name: name, Value: tok.Value}
		key := tokenKey{host: host, lowerName: lowerName}
		if idx, exists := tokenIndex[key]; exists {
			tokens[idx] = normTok
		} else {
			tokenIndex[key] = len(tokens)
			tokens = append(tokens, normTok)
		}
		tokenHeaderSet[lowerName] = struct{}{}
	}
	tokenHeaders := make([]string, 0, len(tokenHeaderSet))
	for h := range tokenHeaderSet {
		tokenHeaders = append(tokenHeaders, h)
	}
	slices.Sort(tokenHeaders)

	now := v.now().UTC().Truncate(time.Second)

	v.mu.Lock()
	defer v.mu.Unlock()
	if _, exists := v.sessions[label]; !exists && len(v.sessions) >= maxVaultSessions {
		return SessionSummary{}, fmt.Errorf("session vault is full (max %d sessions)", maxVaultSessions)
	}

	sess := &storedSession{
		label:        label,
		jar:          jar,
		sites:        sites,
		cookies:      cookies,
		tokens:       tokens,
		tokenHeaders: tokenHeaders,
		updatedAt:    now,
	}
	v.sessions[label] = sess

	// Remember secret values in the redaction dictionary; they survive
	// rotation/deletion until process restart so recorded exchanges stay scrubbed.
	changed := false
	for _, c := range cookies {
		if looksSecretCookie(c) {
			if v.rememberSecretLocked(c.Value) {
				changed = true
			}
		}
	}
	for _, tok := range tokens {
		v.knownTokenHeaders[strings.ToLower(tok.Name)] = struct{}{}
		for _, cand := range secretTokenCandidates(tok.Value) {
			if v.rememberSecretLocked(cand) {
				changed = true
			}
		}
	}
	if changed {
		v.rebuildReplacerLocked()
	}

	return sess.summary(), nil
}

// List returns metadata summaries of all live sessions, sorted by label.
// It never returns cookie or token values.
func (v *SessionVault) List() []SessionSummary {
	if v == nil {
		return []SessionSummary{}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]SessionSummary, 0, len(v.sessions))
	for _, s := range v.sessions {
		out = append(out, s.summary())
	}
	slices.SortFunc(out, func(a, b SessionSummary) int {
		return strings.Compare(a.Label, b.Label)
	})
	return out
}

// Delete removes one live session by label from RAM. Remembered redaction
// values are intentionally retained until process restart.
func (v *SessionVault) Delete(label string) bool {
	if v == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(label))
	if key == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.sessions[key]; !ok {
		return false
	}
	delete(v.sessions, key)
	return true
}

// Clear removes all live sessions from RAM and returns how many were deleted.
// Remembered redaction values are intentionally retained until process restart.
func (v *SessionVault) Clear() int {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	n := len(v.sessions)
	clear(v.sessions)
	return n
}

// CredentialsForURL resolves RFC 6265 matching cookies and host-matched token
// headers for the given session label and absolute http(s) URL.
func (v *SessionVault) CredentialsForURL(label, rawURL string) ([]HARHeader, error) {
	if v == nil {
		return nil, ErrSessionNotFound
	}
	key := strings.ToLower(strings.TrimSpace(label))

	v.mu.RLock()
	sess, ok := v.sessions[key]
	if !ok {
		v.mu.RUnlock()
		return nil, ErrSessionNotFound
	}
	// Snapshot the immutable slices stored on sess so we can release the lock quickly.
	sites := sess.sites
	cookies := sess.cookies
	tokens := sess.tokens
	now := v.now()
	v.mu.RUnlock()

	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, ErrSessionScopeMismatch
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrSessionScopeMismatch
	}
	reqHost, err := NormalizeSessionHost(u.Hostname())
	if err != nil {
		return nil, ErrSessionScopeMismatch
	}
	if !HostMatchesSites(reqHost, sites) {
		return nil, ErrSessionScopeMismatch
	}
	reqPath := u.Path
	if reqPath == "" {
		reqPath = "/"
	}

	var matchedCookies []SessionCookie
	for _, c := range cookies {
		if sessionCookieExpired(c.Expires, now) {
			continue
		}
		if c.Secure && scheme != "https" {
			continue
		}
		if !cookieDomainMatchesHost(c.Domain, c.HostOnly, reqHost) {
			continue
		}
		if !cookiePathMatches(reqPath, c.Path) {
			continue
		}
		matchedCookies = append(matchedCookies, c)
	}
	slices.SortFunc(matchedCookies, func(a, b SessionCookie) int {
		if len(a.Path) != len(b.Path) {
			if len(a.Path) > len(b.Path) {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if len(a.Domain) != len(b.Domain) {
			if len(a.Domain) > len(b.Domain) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Value, b.Value)
	})

	var headers []HARHeader
	if len(matchedCookies) > 0 {
		parts := make([]string, 0, len(matchedCookies))
		for _, c := range matchedCookies {
			parts = append(parts, c.Name+"="+c.Value)
		}
		headers = append(headers, HARHeader{
			Name:  "Cookie",
			Value: strings.Join(parts, "; "),
		})
	}

	// Host-exact tokens, lowercase-deduped and sorted by header name for determinism.
	matchedTokens := make(map[string]SessionToken)
	for _, tok := range tokens {
		if tok.Host == reqHost {
			matchedTokens[strings.ToLower(tok.Name)] = tok
		}
	}
	if len(matchedTokens) > 0 {
		names := make([]string, 0, len(matchedTokens))
		for lowerName := range matchedTokens {
			names = append(names, lowerName)
		}
		slices.Sort(names)
		for _, lowerName := range names {
			tok := matchedTokens[lowerName]
			headers = append(headers, HARHeader{Name: tok.Name, Value: tok.Value})
		}
	}

	if len(headers) == 0 {
		return nil, ErrSessionEmpty
	}
	return headers, nil
}

func sessionCookieExpired(expires float64, now time.Time) bool {
	if expires <= 0 {
		return false
	}
	if expires > 253402300799 { // year 9999; avoid int64 overflow
		return false
	}
	sec, frac := math.Modf(expires)
	return time.Unix(int64(sec), int64(frac*1e9)).Before(now)
}

func cookieDomainMatchesHost(cookieDomain string, hostOnly bool, reqHost string) bool {
	bare := strings.TrimPrefix(strings.ToLower(cookieDomain), ".")
	if bare == "" {
		return false
	}
	if hostOnly || isVaultIP(reqHost) {
		return reqHost == bare
	}
	return reqHost == bare || strings.HasSuffix(reqHost, "."+bare)
}

// cookiePathMatches implements RFC 6265 section 5.1.4 path-match.
func cookiePathMatches(reqPath, cookiePath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	if strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return len(reqPath) > len(cookiePath) && reqPath[len(cookiePath)] == '/'
}

func isAllDecimalDigits(s string) bool {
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

func isMixedAlnum(s string) bool {
	hasLetter, hasDigit := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

func eligibleSecretString(s string) bool {
	if len(s) < 8 {
		return false
	}
	if isAllDecimalDigits(s) {
		return false
	}
	if strings.Contains(s, "@") {
		return false
	}
	return true
}

func looksSecretCookie(c SessionCookie) bool {
	v := strings.TrimSpace(c.Value)
	if !eligibleSecretString(v) {
		return false
	}
	if c.HTTPOnly {
		return true
	}
	if vaultSecretNameRe.MatchString(c.Name) {
		return true
	}
	return len(v) >= 24 && isMixedAlnum(v)
}

func secretTokenCandidates(raw string) []string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil
	}
	var out []string
	if eligibleSecretString(v) {
		out = append(out, v)
	}
	fields := strings.Fields(v)
	if len(fields) == 2 && (strings.EqualFold(fields[0], "bearer") || strings.EqualFold(fields[0], "token") || strings.EqualFold(fields[0], "basic")) {
		if eligibleSecretString(fields[1]) {
			out = append(out, fields[1])
		}
	}
	return out
}

func secretVariants(raw string) []string {
	v := strings.TrimSpace(raw)
	if !eligibleSecretString(v) {
		return nil
	}
	seen := make(map[string]struct{}, 5)
	out := make([]string, 0, 5)
	add := func(cand string) {
		if !eligibleSecretString(cand) {
			return
		}
		if _, ok := seen[cand]; ok {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}
	add(v)
	add(url.QueryEscape(v))
	if unescaped, err := url.QueryUnescape(v); err == nil {
		add(unescaped)
	}
	if jb, err := json.Marshal(v); err == nil && len(jb) >= 2 {
		add(string(jb[1 : len(jb)-1]))
	}
	var noHTML bytes.Buffer
	enc := json.NewEncoder(&noHTML)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err == nil {
		jb := bytes.TrimSpace(noHTML.Bytes())
		if len(jb) >= 2 {
			add(string(jb[1 : len(jb)-1]))
		}
	}
	return out
}

func (v *SessionVault) rememberSecretLocked(raw string) bool {
	variants := secretVariants(raw)
	changed := false
	for _, s := range variants {
		if el, ok := v.redactionMap[s]; ok {
			v.redactionLRU.MoveToFront(el)
			continue
		}
		for v.redactionLRU.Len() >= maxVaultRedactionValues {
			oldest := v.redactionLRU.Back()
			if oldest == nil {
				break
			}
			delete(v.redactionMap, oldest.Value.(string))
			v.redactionLRU.Remove(oldest)
		}
		el := v.redactionLRU.PushFront(s)
		v.redactionMap[s] = el
		changed = true
	}
	return changed
}

func (v *SessionVault) rebuildReplacerLocked() {
	if len(v.redactionMap) == 0 {
		v.replacer = nil
		return
	}
	keys := make([]string, 0, len(v.redactionMap))
	for k := range v.redactionMap {
		keys = append(keys, k)
	}
	// Longest-first so composite values (e.g. "Bearer <tok>") are scrubbed as one
	// unit before shorter substrings ("<tok>").
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) != len(b) {
			if len(a) > len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	pairs := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		pairs = append(pairs, k, vaultRedactedPlaceholder)
	}
	v.replacer = strings.NewReplacer(pairs...)
}

// RedactBytes replaces all remembered secret values (longest-first) with "[hidden]".
func (v *SessionVault) RedactBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return append([]byte(nil), raw...)
	}
	if v == nil {
		return append([]byte(nil), raw...)
	}
	v.mu.RLock()
	repl := v.replacer
	v.mu.RUnlock()
	if repl == nil {
		return append([]byte(nil), raw...)
	}
	return []byte(repl.Replace(string(raw)))
}

// RedactHead scrubs Cookie, Authorization, Proxy-Authorization, Set-Cookie,
// and any credential/token header values in an HTTP request or response head to
// "[hidden]", and replaces any remembered vault secrets appearing anywhere else
// in the head (including request lines, Location, or custom headers).
func (v *SessionVault) RedactHead(rawHead []byte) []byte {
	if len(rawHead) == 0 {
		return append([]byte(nil), rawHead...)
	}
	var repl *strings.Replacer
	var knownTokens map[string]struct{}
	if v != nil {
		v.mu.RLock()
		repl = v.replacer
		if len(v.knownTokenHeaders) > 0 {
			knownTokens = make(map[string]struct{}, len(v.knownTokenHeaders))
			for k := range v.knownTokenHeaders {
				knownTokens[k] = struct{}{}
			}
		}
		v.mu.RUnlock()
	}
	redactStr := func(s string) string {
		if repl == nil || s == "" {
			return s
		}
		return repl.Replace(s)
	}

	s := string(rawHead)
	var out strings.Builder
	out.Grow(len(s))
	lineIdx := 0
	inHeaders := true
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, eol string
		if nl < 0 {
			line = s
			s = ""
		} else {
			if nl > 0 && s[nl-1] == '\r' {
				line = s[:nl-1]
				eol = "\r\n"
			} else {
				line = s[:nl]
				eol = "\n"
			}
			s = s[nl+1:]
		}
		if lineIdx == 0 {
			out.WriteString(redactStr(line))
			out.WriteString(eol)
			lineIdx++
			continue
		}
		if !inHeaders {
			out.WriteString(redactStr(line))
			out.WriteString(eol)
			continue
		}
		if line == "" {
			inHeaders = false
			out.WriteString(eol)
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			out.WriteString(redactStr(line))
			out.WriteString(eol)
			continue
		}
		if isRedactedHeadHeader(name, knownTokens) {
			out.WriteString(name)
			out.WriteString(": ")
			out.WriteString(vaultRedactedPlaceholder)
			out.WriteString(eol)
		} else {
			out.WriteString(redactHeadNonCredentialLine(redactStr(line)))
			out.WriteString(eol)
		}
	}
	return []byte(out.String())
}

func isRedactedHeadHeader(name string, knownTokens map[string]struct{}) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cookie", "set-cookie", "authorization", "proxy-authorization":
		return true
	}
	if _, ok := knownTokens[lower]; ok {
		return true
	}
	return lower != "user-agent" && !strings.HasPrefix(lower, "sec-") && accessCredentialHeaderRe.MatchString(lower)
}

func redactHeadNonCredentialLine(line string) string {
	jwts := accessJWTs(line)
	if len(jwts) == 0 {
		return line
	}
	for _, tok := range jwts {
		line = strings.ReplaceAll(line, tok, vaultRedactedPlaceholder)
	}
	return line
}
