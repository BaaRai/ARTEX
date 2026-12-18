package server

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ParseFrameAncestors parses ARTEX_FRAME_ANCESTORS: a comma-separated list of
// exact parent origins allowed to embed the console in an iframe. An empty
// value returns "" and keeps the default (frame-ancestors 'self' and
// X-Frame-Options: SAMEORIGIN).
//
// Only https://host[:port] is accepted: no path, query, fragment, credentials,
// wildcard or IPv6 literal. HTTPS is required because CSP's http source also
// matches the HTTPS origin on the same host (scheme upgrade), which would
// grant more than an exact origin. The result is the space-separated CSP
// source list, with IDNA host names in ASCII form.
func ParseFrameAncestors(raw string) (string, error) {
	seen := make(map[string]bool)
	origins := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Opaque != "" {
			return "", fmt.Errorf("invalid origin %q: use https://host[:port]", origin)
		}
		if u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(origin, "#") {
			return "", fmt.Errorf("invalid origin %q: use scheme://host[:port] with no path, query, fragment or credentials", origin)
		}
		if strings.ContainsAny(u.Host, "*;'\" \t\r\n%[]") {
			return "", fmt.Errorf("invalid origin %q: wildcard, control characters and IPv6 literals are not allowed", origin)
		}
		host, err := idna.Lookup.ToASCII(u.Hostname())
		if err != nil {
			return "", fmt.Errorf("invalid origin %q: hostname is not valid: %w", origin, err)
		}
		if host == "" {
			return "", fmt.Errorf("invalid origin %q: hostname is empty after IDNA conversion", origin)
		}
		host = strings.ToLower(host)
		if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
			return "", fmt.Errorf("invalid origin %q: hostname has an empty label", origin)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n > 65535 {
				return "", fmt.Errorf("invalid origin %q: port must be at most 65535", origin)
			}
			host += ":" + port
		}
		normalized := u.Scheme + "://" + host
		if !seen[normalized] {
			seen[normalized] = true
			origins = append(origins, normalized)
		}
	}
	return strings.Join(origins, " "), nil
}

// WithFrameAncestors replaces the default frame-ancestors 'self' /
// X-Frame-Options: SAMEORIGIN with the space-separated CSP source list from
// ParseFrameAncestors. With an empty list the old, self-only behavior remains.
func WithFrameAncestors(ancestors string) Option {
	return func(s *Server) { s.frameAncestors = ancestors }
}
