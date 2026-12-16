package sharedbrowser

import (
	"net/http"
	"net/url"
	"strings"
)

// originMatchesRequest reports whether the request's single Origin header names
// the same scheme and host:port as the request target. Used by the CDP proxy
// upgrader so a cross-origin page cannot drive the shared browser.
func originMatchesRequest(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(o.Scheme, scheme) && hostWithPort(o.Host, scheme) == hostWithPort(r.Host, scheme)
}

// hostWithPort returns host in lower case with its port, the scheme's default
// when host names none.
func hostWithPort(host, scheme string) string {
	u := url.URL{Host: host}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}
