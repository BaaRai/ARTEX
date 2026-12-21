package agent

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	wireCoverageMaxDepth  = 8
	wireCoverageMaxRoutes = 2048
	wireCoverageMaxVhosts = 1024
)

// WireRouteCoverage is one HTTP route a recorded RawHTTP/RaceHTTP call sent.
type WireRouteCoverage struct {
	Method string
	Host   string
	Path   string
}

// WireCallCoverage is the routing information extracted from one recorded
// RawHTTP/RaceHTTP tool call. It is used only to decide whether a passive
// causal lead was already exercised; no value is ever rendered as an
// instruction outside the planner's data envelope.
type WireCallCoverage struct {
	Tool   string
	Routes []WireRouteCoverage
	Vhosts []string
}

type wireCoverageHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireCoveragePart struct {
	Method      string               `json:"method"`
	URL         string               `json:"url"`
	Headers     []wireCoverageHeader `json:"headers"`
	RawWire     string               `json:"raw_wire"`
	Requests    []wireCoveragePart   `json:"requests"`
	DesyncProbe *wireCoverageDesync  `json:"desync_probe"`
}

type wireCoverageDesync struct {
	Carrier      *wireCoveragePart `json:"carrier"`
	Smuggled     *wireCoveragePart `json:"smuggled"`
	Follower     *wireCoveragePart `json:"follower"`
	SmuggledHost string            `json:"smuggled_host"`
}

type wireCoverageRace struct {
	Requests      []wireCoveragePart `json:"requests"`
	Single        *wireCoveragePart  `json:"single"`
	BetweenRounds *wireCoveragePart  `json:"between_rounds"`
}

// ParseWireCallCoverage parses the JSON input recorded for a RawHTTP or
// RaceHTTP tool call. Summary-only activity rows carry the tool name as a
// prefix, which is stripped before parsing. Malformed or unsupported input
// yields an empty coverage value rather than an error.
func ParseWireCallCoverage(tool, input string) WireCallCoverage {
	out := WireCallCoverage{Tool: strings.TrimSpace(tool)}
	raw := strings.TrimSpace(input)
	if raw == "" {
		return out
	}
	if !strings.HasPrefix(raw, "{") && !strings.HasPrefix(raw, "[") {
		t := strings.TrimSpace(tool)
		if t != "" && len(raw) >= len(t) && strings.EqualFold(raw[:len(t)], t) {
			raw = strings.TrimSpace(raw[len(t):])
		}
	}
	switch {
	case strings.EqualFold(strings.TrimSpace(tool), "RaceHTTP"):
		var root wireCoverageRace
		if json.Unmarshal([]byte(raw), &root) != nil {
			return out
		}
		for i := range root.Requests {
			parseWireCoveragePart(root.Requests[i], nil, 0, &out)
		}
		if root.Single != nil {
			parseWireCoveragePart(*root.Single, nil, 0, &out)
		}
		if root.BetweenRounds != nil {
			parseWireCoveragePart(*root.BetweenRounds, nil, 0, &out)
		}
	case strings.EqualFold(strings.TrimSpace(tool), "RawHTTP"):
		var root wireCoveragePart
		if json.Unmarshal([]byte(raw), &root) != nil {
			return out
		}
		parseWireCoveragePart(root, nil, 0, &out)
	default:
		var root wireCoveragePart
		if json.Unmarshal([]byte(raw), &root) == nil &&
			(root.URL != "" || root.Method != "" || root.RawWire != "" || len(root.Requests) > 0 || root.DesyncProbe != nil) {
			parseWireCoveragePart(root, nil, 0, &out)
			return out
		}
		var race wireCoverageRace
		if json.Unmarshal([]byte(raw), &race) == nil {
			for i := range race.Requests {
				parseWireCoveragePart(race.Requests[i], nil, 0, &out)
			}
			if race.Single != nil {
				parseWireCoveragePart(*race.Single, nil, 0, &out)
			}
			if race.BetweenRounds != nil {
				parseWireCoveragePart(*race.BetweenRounds, nil, 0, &out)
			}
		}
	}
	return out
}

func resolveWireCoverageURL(raw string, base *url.URL) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	if !u.IsAbs() && base != nil {
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	return u
}

func parseWireCoveragePart(in wireCoveragePart, base *url.URL, depth int, out *WireCallCoverage) {
	if out == nil || depth > wireCoverageMaxDepth {
		return
	}
	if len(out.Routes) >= wireCoverageMaxRoutes && len(out.Vhosts) >= wireCoverageMaxVhosts {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	urlAuth, urlPath := "", "/"
	var resolved *url.URL
	if u := resolveWireCoverageURL(in.URL, base); u != nil {
		resolved = u
		if u.Host != "" {
			urlAuth = wireURLAuthority(u)
		}
		if p := u.EscapedPath(); p != "" {
			urlPath = p
		}
	}
	rawMethod, rawPath, rawHosts := "", "", []string(nil)
	if strings.TrimSpace(in.RawWire) != "" {
		rawMethod, rawPath, rawHosts = parseRawWireCoverage(in.RawWire)
	}
	if rawMethod != "" {
		method = rawMethod
	}
	if method == "" {
		method = "GET"
	}
	path := urlPath
	if rawPath != "" {
		path = rawPath
	}
	for _, h := range in.Headers {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "host") {
			continue
		}
		if auth := canonicalWireAuthority(h.Value); auth != "" {
			addWireCoverageVhost(out, auth)
		}
	}
	for _, h := range rawHosts {
		addWireCoverageVhost(out, h)
	}
	if urlAuth != "" {
		addWireCoverageVhost(out, urlAuth)
	}
	routeHost := urlAuth
	if routeHost == "" && len(rawHosts) > 0 {
		routeHost = rawHosts[0]
	}
	if routeHost != "" && path != "" {
		addWireCoverageRoute(out, WireRouteCoverage{Method: method, Host: routeHost, Path: path})
	}
	if d := in.DesyncProbe; d != nil {
		dbase := resolved
		if dbase == nil {
			dbase = base
		}
		if d.Carrier != nil {
			if u := resolveWireCoverageURL(d.Carrier.URL, dbase); u != nil {
				dbase = u
			}
		}
		if auth := canonicalWireAuthority(d.SmuggledHost); auth != "" {
			addWireCoverageVhost(out, auth)
		}
		if d.Carrier != nil {
			parseWireCoveragePart(*d.Carrier, dbase, depth+1, out)
		}
		if d.Smuggled != nil {
			parseWireCoveragePart(*d.Smuggled, dbase, depth+1, out)
		}
		if d.Follower != nil {
			parseWireCoveragePart(*d.Follower, dbase, depth+1, out)
		}
	}
	for i := range in.Requests {
		parseWireCoveragePart(in.Requests[i], base, depth+1, out)
	}
}

func addWireCoverageRoute(out *WireCallCoverage, route WireRouteCoverage) {
	if out == nil || len(out.Routes) >= wireCoverageMaxRoutes || route.Host == "" || route.Path == "" {
		return
	}
	for _, have := range out.Routes {
		if have.Method == route.Method && wireAuthoritiesMatch(have.Host, route.Host) && have.Path == route.Path {
			return
		}
	}
	out.Routes = append(out.Routes, route)
}

func addWireCoverageVhost(out *WireCallCoverage, vhost string) {
	auth := canonicalWireAuthority(vhost)
	if out == nil || auth == "" || len(out.Vhosts) >= wireCoverageMaxVhosts {
		return
	}
	for _, have := range out.Vhosts {
		if wireAuthoritiesMatch(have, auth) {
			return
		}
	}
	out.Vhosts = append(out.Vhosts, auth)
}

func parseRawWireCoverage(raw string) (method, path string, hosts []string) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 {
		return "", "", nil
	}
	fields := strings.Fields(lines[0])
	if len(fields) >= 2 {
		method = strings.ToUpper(fields[0])
		path = fields[1]
		if u := resolveWireCoverageURL(path, nil); u != nil {
			if p := u.EscapedPath(); p != "" {
				path = p
			} else {
				path = "/"
			}
		}
	}
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "host") {
			continue
		}
		if auth := canonicalWireAuthority(strings.TrimSpace(value)); auth != "" {
			hosts = append(hosts, auth)
		}
	}
	return method, path, hosts
}

func wireURLAuthority(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return ""
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return ""
		}
	}
	port = normalizeWirePort(port)
	if port == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func canonicalWireAuthority(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'<>")
	if s == "" || strings.ContainsAny(s, " \t\r\n/?#@") {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u == nil || u.Host == "" {
			return ""
		}
		return wireURLAuthority(u)
	}
	host, port := wireSplitAuthority(s)
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		if port != "" {
			return net.JoinHostPort(host, port)
		}
		return "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func normalizeWirePort(raw string) string {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}

func wireSplitAuthority(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end <= 1 {
			return "", ""
		}
		host = strings.ToLower(strings.TrimSuffix(s[1:end], "."))
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", ""
			}
			port = normalizeWirePort(rest[1:])
			if port == "" {
				return "", ""
			}
		}
		return host, port
	}
	if strings.Count(s, ":") == 1 {
		h, p, ok := strings.Cut(s, ":")
		if !ok {
			return "", ""
		}
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		port = normalizeWirePort(p)
		if host == "" || port == "" {
			return "", ""
		}
		return host, port
	}
	if strings.Contains(s, ":") {
		// Bare IPv6 literal (no brackets): accept only valid IP syntax.
		host = strings.ToLower(strings.TrimSuffix(s, "."))
		if net.ParseIP(host) == nil {
			return "", ""
		}
		return host, ""
	}
	return strings.ToLower(strings.TrimSuffix(s, ".")), ""
}

func wireAuthoritiesMatch(a, b string) bool {
	ah, ap := wireSplitAuthority(a)
	bh, bp := wireSplitAuthority(b)
	if ah == "" || bh == "" || ah != bh {
		return false
	}
	if ap == bp {
		return true
	}
	if ap == "" {
		return bp == "80" || bp == "443"
	}
	if bp == "" {
		return ap == "80" || ap == "443"
	}
	return false
}

func wireMethodsMatch(a, b string) bool {
	a = strings.ToUpper(strings.TrimSpace(a))
	b = strings.ToUpper(strings.TrimSpace(b))
	if a == "" || b == "" {
		return true
	}
	return a == b
}

func wirePathClean(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "/"
	}
	return s
}

func wirePathMatchesTemplate(path, template string) bool {
	path = wirePathClean(path)
	template = wirePathClean(template)
	if path == template {
		return true
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	if decoded, err := url.PathUnescape(template); err == nil {
		template = decoded
	}
	if path == template {
		return true
	}
	if !strings.Contains(template, "{") {
		return false
	}
	ts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	ps := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(ts) != len(ps) {
		return false
	}
	for i := range ts {
		if strings.HasPrefix(ts[i], "{") && strings.HasSuffix(ts[i], "}") {
			if ps[i] == "" {
				return false
			}
			continue
		}
		if ts[i] != ps[i] {
			return false
		}
	}
	return true
}

// CoversRoute reports whether the recorded wire call targeted the same host,
// HTTP method and path template.
func (c WireCallCoverage) CoversRoute(host, method, template string) bool {
	targetHost := canonicalWireAuthority(host)
	if targetHost == "" {
		return false
	}
	for _, route := range c.Routes {
		if !wireAuthoritiesMatch(route.Host, targetHost) {
			continue
		}
		if !wireMethodsMatch(route.Method, method) {
			continue
		}
		if wirePathMatchesTemplate(route.Path, template) {
			return true
		}
	}
	return false
}

// TestsVhost reports whether the recorded wire call used the candidate virtual
// host via smuggled_host, an explicit Host header, a raw_wire Host line or its
// request URL.
func (c WireCallCoverage) TestsVhost(vhost string) bool {
	target := canonicalWireAuthority(vhost)
	if target == "" {
		return false
	}
	for _, have := range c.Vhosts {
		if wireAuthoritiesMatch(have, target) {
			return true
		}
	}
	return false
}
