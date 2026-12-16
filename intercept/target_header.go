package intercept

import "strings"

// nonRoutingHeaders are request headers whose value claims where a request
// came from, or what page referred it. A client sends the value to the
// destination it connects to; the value never names that destination. Reading
// one as a target opened an approval request for the claimed address, for
// example 127.0.0.1 in a header-injection test (#1196). Routing headers are
// not here: Host and User-Agent stay targets, as does every header not listed.
var nonRoutingHeaders = strSet(
	"forwarded",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-port",
	"x-forwarded-proto", "x-forwarded-server",
	"x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip",
	"referer", "referrer", "origin",
)

// nonRoutingHeaderValue reports whether a header option value is one
// non-routing header. A value with a line break could carry a second header,
// and a value without a colon is not a header this file can prove, so both
// stay scanned.
func nonRoutingHeaderValue(value string) bool {
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	name, _, ok := strings.Cut(value, ":")
	return ok && nonRoutingHeaders[strings.ToLower(strings.TrimSpace(name))]
}
