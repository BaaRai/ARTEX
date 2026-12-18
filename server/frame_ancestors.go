package server

import (
	"fmt"
	"net/url"
	"strings"
)

// ParseFrameAncestors parses ARTEX_FRAME_ANCESTORS: a comma-separated list of
// exact parent origins allowed to embed the console in an iframe. An empty
// value returns "" and keeps the default (frame-ancestors 'self' and
// X-Frame-Options: SAMEORIGIN).
//
// Only scheme://host[:port] is accepted: no path, query, fragment, credentials
// or wildcard. The result is the space-separated CSP source list.
func ParseFrameAncestors(raw string) (string, error) {
	seen := make(map[string]bool)
	origins := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" {
			return "", fmt.Errorf("invalid origin %q: use scheme://host[:port]", origin)
		}
		if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("invalid origin %q: use scheme://host[:port] with no path, query, fragment or credentials", origin)
		}
		if strings.ContainsAny(u.Host, "*;'\" \t\r\n%") {
			return "", fmt.Errorf("invalid origin %q: wildcard and control characters are not allowed", origin)
		}
		normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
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
