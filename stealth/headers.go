package stealth

import (
	"net/http"
	"net/textproto"
	"strings"
)

// managedHeaderNames are all header names a browser profile may set.
var managedHeaderNames = []string{
	"User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection",
	"Upgrade-Insecure-Requests", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
	"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest",
}

// knownProfileValue reports whether v is one of the values ARTEX itself may
// have placed in a profile-managed header. Redirects copy the previous
// request's headers; recognising a profile value lets the transport replace it
// with the newly selected profile instead of leaving a mixed identity, while an
// operator-supplied value (including an explicit empty User-Agent) is kept.
func knownProfileValue(canonical, v string) bool {
	for _, p := range profiles {
		for _, method := range []string{"GET", "POST"} {
			for _, f := range headersForMethod(p, method) {
				if textproto.CanonicalMIMEHeaderKey(f.Name) == canonical && f.Value == v {
					return true
				}
			}
		}
	}
	return false
}

func headerPresent(h http.Header, canonical string) bool {
	if h == nil {
		return false
	}
	if _, ok := h[canonical]; ok {
		return true
	}
	for k := range h {
		if strings.EqualFold(k, canonical) {
			return true
		}
	}
	return false
}

func headerValues(h http.Header, canonical string) []string {
	if vals, ok := h[canonical]; ok {
		return vals
	}
	for k, vals := range h {
		if strings.EqualFold(k, canonical) {
			return vals
		}
	}
	return nil
}

func setHeader(h http.Header, canonical, _ string, value string) {
	// Store under the canonical key so Header.Get works; the HTTP/1.1 writer
	// emits the profile's wire spelling (sec-ch-ua etc. are lower case in
	// browsers) using the profile header order.
	h[canonical] = []string{value}
}

// ApplyHeaders adds the profile's headers to h. An existing header is kept
// unless it is one of ARTEX's own profile values (so redirects stay coherent)
// or it is absent. Host is left to the transport. Explicit empty values are
// preserved.
func ApplyHeaders(h http.Header, p Profile, method string) {
	if h == nil {
		return
	}
	fields := headersForMethod(p, method)
	// Drop profile-managed headers the new profile does not send (for example
	// sec-ch-ua after a redirect that selects Firefox), unless the caller set
	// a value of its own.
	want := map[string]bool{}
	for _, f := range fields {
		want[textproto.CanonicalMIMEHeaderKey(f.Name)] = true
	}
	for _, canon := range managedHeaderNames {
		if want[canon] {
			continue
		}
		vals := headerValues(h, canon)
		if len(vals) == 0 || !knownProfileValue(canon, vals[0]) {
			continue
		}
		for k := range h {
			if strings.EqualFold(k, canon) {
				delete(h, k)
			}
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.Name, "Host") {
			continue
		}
		canonical := textproto.CanonicalMIMEHeaderKey(f.Name)
		if vals := headerValues(h, canonical); len(vals) > 0 && vals[0] != "" {
			if !knownProfileValue(canonical, vals[0]) {
				continue
			}
		} else if headerPresent(h, canonical) && len(vals) == 0 {
			// Present with no values: treat as explicitly supplied.
			continue
		} else if headerPresent(h, canonical) && len(vals) > 0 && vals[0] == "" {
			// Explicit empty value (for example User-Agent: "") stays as given.
			continue
		}
		setHeader(h, canonical, f.Name, f.Value)
	}
}

// ApplyUserAgent adds only the profile's User-Agent when no User-Agent header
// is present. It is used by replay, where the operator's edited headers must
// otherwise go out as given (an explicit empty User-Agent stays empty).
func ApplyUserAgent(h http.Header, p Profile) {
	if h == nil || headerPresent(h, "User-Agent") {
		return
	}
	h["User-Agent"] = []string{p.UserAgent}
}

// IsBrowserUserAgent reports whether ua looks like a realistic browser
// User-Agent (Mozilla/5.0 ...) rather than a Go/ARTEX/client default.
func IsBrowserUserAgent(ua string) bool {
	return strings.HasPrefix(ua, "Mozilla/5.0 ") &&
		!strings.Contains(ua, "Go-http-client") &&
		!strings.Contains(strings.ToLower(ua), "artex")
}
