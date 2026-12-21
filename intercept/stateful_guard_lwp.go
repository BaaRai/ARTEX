package intercept

import "strings"

// mutatingPerlLWP reports whether the command is a mutating request from
// libwww-perl's command-line clients, which the per-client curl/wget/HTTPie
// flags never covered:
//   - the POST, PUT and DELETE programs send that method by definition, with the
//     arguments as the body;
//   - lwp-request takes the method from -m/--method.
//
// The method option is read from the parsed arguments, not from the command
// text, so a header value that merely contains "-m POST" (lwp-request -H
// 'X-Note: -m POST' …) does not make a GET look mutating. An explicit method on
// the named programs is honoured the same way: POST -m GET is a read.
//
// prog is already lower-cased and reduced to the program name.
func mutatingPerlLWP(prog string, rest []callWord) bool {
	switch prog {
	case "post", "put", "delete":
		if method, ok := lwpMethodOption(rest); ok {
			return isMutatingHTTPMethod(method)
		}
		return true
	case "lwp-request":
		method, ok := lwpMethodOption(rest)
		return ok && isMutatingHTTPMethod(method)
	}
	return false
}

// lwpMethodOption reads the method option of libwww-perl's clients, which spell
// it -m/--method rather than curl's -X: -m POST, -mPOST, --method POST and
// --method=POST.
func lwpMethodOption(rest []callWord) (string, bool) {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.Literal {
			continue
		}
		v := w.Value
		switch {
		case v == "-m" || v == "--method":
			if i+1 < len(rest) && rest[i+1].Literal {
				return rest[i+1].Value, true
			}
		case strings.HasPrefix(v, "--method="):
			return v[len("--method="):], true
		case strings.HasPrefix(v, "-m") && len(v) > 2:
			return v[2:], true
		}
	}
	return "", false
}
