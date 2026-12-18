// Package stealth provides coherent browser impersonation for ARTEX's
// target-facing HTTP clients: realistic request headers, browser TLS
// ClientHello/ALPN fingerprints (via uTLS) and HTTP/2, with HTTP proxy support.
package stealth

import (
	"strings"

	utls "github.com/refraction-networking/utls"
)

// HeaderField is one header in a browser profile. Name keeps the wire spelling
// (for example sec-ch-ua is lower case in Chromium) so HTTP/1.1 requests can be
// written in the browser's header order.
type HeaderField struct {
	Name  string
	Value string
}

// Profile is one coherent browser identity: headers, User-Agent and TLS
// ClientHello. All fields of one profile belong together; do not mix fields
// from different profiles.
type Profile struct {
	Name           string
	Browser        string
	OS             string
	UserAgent      string
	Headers        []HeaderField
	TLSClientHello utls.ClientHelloID
}

// Header returns the first header value in the profile, or "".
func (p Profile) Header(name string) string {
	for _, f := range p.Headers {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// chromeHeaders builds the Chromium-family header set in the order Chrome sends
// it for a top-level navigation. Platform selects sec-ch-ua-platform.
func chromeHeaders(ua, brands, platform string) []HeaderField {
	return []HeaderField{
		{"Connection", "keep-alive"},
		{"sec-ch-ua", brands},
		{"sec-ch-ua-mobile", "?0"},
		{"sec-ch-ua-platform", `"` + platform + `"`},
		{"Upgrade-Insecure-Requests", "1"},
		{"User-Agent", ua},
		{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{"Sec-Fetch-Site", "none"},
		{"Sec-Fetch-Mode", "navigate"},
		{"Sec-Fetch-User", "?1"},
		{"Sec-Fetch-Dest", "document"},
		{"Accept-Encoding", "gzip, deflate, br, zstd"},
		{"Accept-Language", "en-US,en;q=0.9"},
	}
}

// firefoxHeaders builds the Firefox header set in Firefox's send order.
func firefoxHeaders(ua string) []HeaderField {
	return []HeaderField{
		{"User-Agent", ua},
		{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		{"Accept-Language", "en-US,en;q=0.5"},
		{"Accept-Encoding", "gzip, deflate, br"},
		{"Connection", "keep-alive"},
		{"Upgrade-Insecure-Requests", "1"},
		{"Sec-Fetch-Dest", "document"},
		{"Sec-Fetch-Mode", "navigate"},
		{"Sec-Fetch-Site", "none"},
		{"Sec-Fetch-User", "?1"},
	}
}

// safariHeaders builds the Safari header set in Safari's send order. Safari 16
// does not send the Chromium client hints or Sec-Fetch-* headers.
func safariHeaders(ua string) []HeaderField {
	return []HeaderField{
		{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		{"Accept-Language", "en-US,en;q=0.9"},
		{"Accept-Encoding", "gzip, deflate, br"},
		{"Connection", "keep-alive"},
		{"User-Agent", ua},
		{"Upgrade-Insecure-Requests", "1"},
	}
}

// profiles is the ordered profile table. Versions match the uTLS ClientHello
// parrots available in the pinned uTLS release, keeping UA and TLS coherent.
var profiles = []Profile{
	{
		Name:    "chrome-windows",
		Browser: "chrome",
		OS:      "windows",
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
		Headers:        chromeHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36", `"Chromium";v="133", "Google Chrome";v="133", "Not-A.Brand";v="99"`, "Windows"),
		TLSClientHello: utls.HelloChrome_133,
	},
	{
		Name:    "chrome-macos",
		Browser: "chrome",
		OS:      "macos",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
		Headers:        chromeHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36", `"Chromium";v="133", "Google Chrome";v="133", "Not-A.Brand";v="99"`, "macOS"),
		TLSClientHello: utls.HelloChrome_133,
	},
	{
		Name:    "edge-windows",
		Browser: "edge",
		OS:      "windows",
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0",
		Headers:        chromeHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0", `"Chromium";v="133", "Microsoft Edge";v="133", "Not-A.Brand";v="99"`, "Windows"),
		TLSClientHello: utls.HelloChrome_133,
	},
	{
		Name:           "firefox-windows",
		Browser:        "firefox",
		OS:             "windows",
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
		Headers:        firefoxHeaders("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0"),
		TLSClientHello: utls.HelloFirefox_120,
	},
	{
		Name:           "firefox-macos",
		Browser:        "firefox",
		OS:             "macos",
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0",
		Headers:        firefoxHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0"),
		TLSClientHello: utls.HelloFirefox_120,
	},
	{
		Name:           "safari-macos",
		Browser:        "safari",
		OS:             "macos",
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Safari/605.1.15",
		Headers:        safariHeaders("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Safari/605.1.15"),
		TLSClientHello: utls.HelloSafari_16_0,
	},
}

// Profiles returns a copy of the ordered profile table.
func Profiles() []Profile {
	out := make([]Profile, len(profiles))
	copy(out, profiles)
	return out
}

// ProfileByName returns the named profile (case-insensitive).
func ProfileByName(name string) (Profile, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// headersForMethod adapts the navigation header set to a non-navigation fetch
// (XHR/fetch) so Sec-Fetch-* and Accept stay coherent for the method.
func headersForMethod(p Profile, method string) []HeaderField {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" || m == "GET" || m == "HEAD" {
		return p.Headers
	}
	out := make([]HeaderField, 0, len(p.Headers))
	for _, f := range p.Headers {
		switch strings.ToLower(f.Name) {
		case "accept":
			out = append(out, HeaderField{Name: f.Name, Value: "*/*"})
		case "upgrade-insecure-requests":
			// Upgrade-Insecure-Requests is a navigation-only header.
		case "sec-fetch-site":
			out = append(out, HeaderField{Name: f.Name, Value: "cross-site"})
		case "sec-fetch-mode":
			out = append(out, HeaderField{Name: f.Name, Value: "cors"})
		case "sec-fetch-dest":
			out = append(out, HeaderField{Name: f.Name, Value: "empty"})
		case "sec-fetch-user":
			// Sec-Fetch-User is only sent for user-activated navigations.
		default:
			out = append(out, f)
		}
	}
	return out
}
