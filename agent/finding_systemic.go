package agent

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Weaknesses of a server's configuration show on every page of a host. Reported
// page by page they fill the list with one defect, so they are keyed by the host
// and by exactly what is missing. Another host stays a finding of its own: its
// address would be lost in the first one.

var systemicHeaders = []struct {
	name string
	re   *regexp.Regexp
}{
	{"hsts", regexp.MustCompile(` hsts | strict transport security `)},
	{"csp", regexp.MustCompile(` csp | content security policy `)},
	{"xfo", regexp.MustCompile(` x frame options `)},
	{"nosniff", regexp.MustCompile(` x content type options | nosniff `)},
	{"referrer", regexp.MustCompile(` referrer policy `)},
	{"permissions", regexp.MustCompile(` permissions policy `)},
	{"httponly", regexp.MustCompile(` http ?only `)},
	{"secure", regexp.MustCompile(` secure (?:flag|attribute) | (?:httponly|samesite) (?:and |or )?secure `)},
	{"samesite", regexp.MustCompile(` same ?site `)},
}

var (
	systemicMissingRe = regexp.MustCompile(` missing | lacks?(?:ing)? | absent | absence | without | no | not set | not enabled `)
	systemicGeneralRe = regexp.MustCompile(` (?:http )?security (?:response )?headers? `)
	systemicBannerRe  = regexp.MustCompile(` (?:server|software|web server) (?:version|banner|header) (?:disclosure|disclosed|exposed|exposure|leak|leakage) | x powered by `)
	systemicTLSRe     = regexp.MustCompile(` (?:weak|outdated|deprecated|insecure|obsolete) (?:ssl|tls)(?: |$)`)
	// Words of a defect that a page has, whatever header made it possible.
	systemicOtherRe = regexp.MustCompile(` (?:xss|scripting|inject[a-z]*|bypass[a-z]*|hijack[a-z]*|steal[a-z]*|theft|takeover|csrf|forgery|rce|execution|smuggl[a-z]*|fixation|clickjacking|cors|credentials?|passwords?|secrets?|keys?) `)
)

// systemicFindingKey returns the key of a configuration weakness, "" for any
// other finding and when no URL names the host.
func systemicFindingKey(in db.RecordFindingInput, corpus string) string {
	name := " " + strings.ReplaceAll(normalizeFingerprintToken(in.Name), "_", " ") + " "
	if strings.TrimSpace(name) == "" || systemicOtherRe.MatchString(name) {
		return ""
	}
	var what []string
	switch {
	case systemicMissingRe.MatchString(name):
		for _, h := range systemicHeaders {
			if h.re.MatchString(name) {
				what = append(what, h.name)
			}
		}
		if len(what) == 0 && systemicGeneralRe.MatchString(name) {
			what = []string{"headers"}
		}
	case systemicBannerRe.MatchString(name):
		what = []string{"banner"}
	case systemicTLSRe.MatchString(name):
		what = []string{"tls"}
	}
	if len(what) == 0 {
		return ""
	}
	// Every URL has to name the same host: a list of hosts is not one of them.
	host := ""
	for _, raw := range fpURLRe.FindAllString(corpus, 8) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)"))
		if err != nil {
			return ""
		}
		h := canonicalURLHost(u)
		if h == "" || host != "" && h != host {
			return ""
		}
		host = h
	}
	if host == "" {
		return ""
	}
	return "systemic\x00" + strings.Join(what, ",") + "\x00" + host
}
