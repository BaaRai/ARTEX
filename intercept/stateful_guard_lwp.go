package intercept

import "regexp"

// lwpMethodRe matches the method option of libwww-perl's lwp-request, which
// spells it -m/--method rather than curl's -X.
var lwpMethodRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-m|--method)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b`)

// mutatingPerlLWP reports whether the command is a mutating request from
// libwww-perl's command-line clients, which the per-client curl/wget/HTTPie
// flags never covered:
//   - the POST, PUT and DELETE programs send that method by definition, with the
//     arguments as the body;
//   - lwp-request takes the method from -m/--method, so it mutates only when that
//     option carries a mutating method. A plain lwp-request, and one with -m GET,
//     stay reads.
//
// prog is already lower-cased and reduced to the program name.
func mutatingPerlLWP(prog, shallow string) bool {
	switch prog {
	case "post", "put", "delete":
		return true
	case "lwp-request":
		return lwpMethodRe.MatchString(shallow)
	}
	return false
}
