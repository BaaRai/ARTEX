package intercept

import (
	"regexp"
	"strings"
)

// scriptPositionalMethodMutating reports whether script text sends a
// mutating HTTP request through a call shape the dotted patterns in
// stateful_guard.go do not spell out:
//
//   - a positional method string: requests, httpx, aiohttp and http.client
//     all take client.request("PATCH", ...) as their generic entry point,
//     so no .patch( ever appears. The keyword form
//     (requests.request(method="POST", ...)) is already covered by
//     mutatingScriptCallRe; the positional form was not, and a PATCH sent
//     this way classified read-only;
//   - a Perl arrow call: LWP::UserAgent sends $ua->post(...), $ua->put(...)
//     and $ua->delete(...), where the dotted pattern needs a dot;
//   - a urllib.request.Request built with a body: Request(url, data=b"..."),
//     and the positional Request(url, b"..."), send a POST even though no
//     method is named and the data= sits outside any urlopen( call.
//     data=None is the explicit no-body form and stays a read;
//   - a requests.Request built with a positional method:
//     Request("PATCH", url) prepares a mutating request before send.
//
// A call shape that only appears inside a printed literal is documentation,
// not a call, and stays a read, the same rule the one-liner patterns use.
var (
	positionalRequestMethodRe  = regexp.MustCompile(`(?i)\.request\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']`)
	perlArrowMutatingRe        = regexp.MustCompile(`(?i)->(?:post|put|patch|delete)\s*\(`)
	requestConstructorMethodRe = regexp.MustCompile(`(?i)\bRequest\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']\s*,`)
	requestConstructorDataRe   = regexp.MustCompile(`\bRequest\s*\([^)]*?\bdata\s*=\s*([A-Za-z_][\w.]*|b?["']|\{|\[)`)
	requestPositionalDataRe    = regexp.MustCompile(`\bRequest\s*\(\s*["']https?://[^"']*["']\s*,\s*(?:b["']|\{|\[)`)
)

func scriptPositionalMethodMutating(text string) bool {
	for _, re := range []*regexp.Regexp{
		positionalRequestMethodRe,
		perlArrowMutatingRe,
		requestConstructorMethodRe,
		requestPositionalDataRe,
	} {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			if !oneLinerMatchIsPrinted(text, loc) {
				return true
			}
		}
	}
	for _, m := range requestConstructorDataRe.FindAllStringSubmatchIndex(text, -1) {
		value := text[m[2]:m[3]]
		if strings.EqualFold(value, "None") || strings.EqualFold(value, "null") || strings.EqualFold(value, "False") {
			continue
		}
		if !oneLinerMatchIsPrinted(text, m[:2]) {
			return true
		}
	}
	return false
}
