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
//     method is named and the data= sits outside any urlopen( call. The
//     body may be a variable (Request(url_var, body)), and the URL may be
//     built by a nested call (Request(build(url), data=body)).
//     data=None is the explicit no-body form and stays a read, and a
//     data= inside the quoted URL is query text, not a body;
//   - a requests.Request built with a positional method:
//     Request("PATCH", url) prepares a mutating request before send. Its
//     two-identifier form Request(method, url) is the read-only shape the
//     positional urllib body must not be confused with, so the qualifier
//     and the imports decide which constructor a call is.
//
// A call shape that only appears inside a printed literal is documentation,
// not a call, and stays a read, the same rule the one-liner patterns use.
var (
	positionalRequestMethodRe  = regexp.MustCompile(`(?i)\.request\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']`)
	perlArrowMutatingRe        = regexp.MustCompile(`(?i)->(?:post|put|patch|delete)\s*\(`)
	requestConstructorMethodRe = regexp.MustCompile(`(?i)\bRequest\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']\s*,`)
	requestConstructorCallRe   = regexp.MustCompile(`\bRequest\s*\(`)
	urlopenCallRe              = regexp.MustCompile(`(?i)\burlopen\s*\(`)
	requestKeywordArgRe        = regexp.MustCompile(`^([A-Za-z_][\w]*)\s*=(?:[^=]|$)`)
	urllibAliasRe              = regexp.MustCompile(`\bimport\s+urllib(?:\.request)?\s+as\s+([A-Za-z_]\w*)|\bfrom\s+urllib\s+import\s+request\s+as\s+([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*=\s*urllib\.request\b`)
	requestsAliasRe            = regexp.MustCompile(`\bimport\s+(?:requests|httpx)\s+as\s+([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*=\s*(?:requests|httpx)\b`)
)

func scriptPositionalMethodMutating(text string) bool {
	for _, re := range []*regexp.Regexp{
		positionalRequestMethodRe,
		perlArrowMutatingRe,
		requestConstructorMethodRe,
	} {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			if !oneLinerMatchIsPrinted(text, loc) {
				return true
			}
		}
	}
	return requestConstructorBodyMutating(text) || urlopenBodyMutating(text)
}

// scriptPositionalMethodMutatingShallow is scriptPositionalMethodMutating
// for shallow and unparseable text, where the script may still carry its
// shell escapes. A double-quoted shell argument escapes every quote in
// the script, as in python3 -c "r.urlopen(\"http://h/x\", data=b\"a=1\")",
// and Bash runs that line even when a later line stops the shell parse
// and sends the whole command to the text fallback. Scanning the raw
// escapes as script syntax leaves the argument scanner inside a literal
// at the escaped closing quote, hiding the comma and the data= after
// it. Decoding the escapes restores the quotes the interpreter
// receives, so that form is scanned here: a data= inside the quoted
// URL stays query text, exactly as in the parsed payload. Text without
// escaped quotes is scanned as it stands. The other patterns in
// textMatchesMutatingHTTP still read the raw text.
func scriptPositionalMethodMutatingShallow(text string) bool {
	if !strings.Contains(text, `\"`) {
		return scriptPositionalMethodMutating(text)
	}
	return scriptPositionalMethodMutating(shellUnescapedQuotes(text))
}

// shellUnescapedQuotes decodes the quote escapes a double-quoted shell
// argument or a JSON string puts in script text: \" becomes the quote
// the interpreter receives. A doubled backslash is copied as a pair, so
// the quote after it stays the literal delimiter it is in the script
// and an escaped backslash before a closing quote cannot reopen it.
func shellUnescapedQuotes(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			switch text[i+1] {
			case '"':
				out.WriteByte('"')
				i++
				continue
			case '\\':
				out.WriteString(`\\`)
				i++
				continue
			}
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// urlopenBodyMutating reports whether any urlopen(...) call carries a
// body. The call name matches case-insensitively, so an alias such as
// URLopen is the same call. urllib's urlopen(url, data=None, ...) sends
// a POST when data is given, as a keyword or as the second positional
// argument. The argument scan keeps a data= inside the quoted URL query
// string from counting, which the flat regex this replaced could not
// tell apart.
func urlopenBodyMutating(text string) bool {
	for _, loc := range urlopenCallRe.FindAllStringIndex(text, -1) {
		if oneLinerMatchIsPrinted(text, loc) {
			continue
		}
		var positional []string
		for _, arg := range splitCallArgs(text, loc[1]-1) {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" {
				continue
			}
			if m := requestKeywordArgRe.FindStringSubmatchIndex(trimmed); m != nil {
				if trimmed[m[2]:m[3]] == "data" && !isNoBodyValue(strings.TrimSpace(trimmed[m[1]-1:])) {
					return true
				}
				continue
			}
			positional = append(positional, trimmed)
		}
		if len(positional) >= 2 && !isNoBodyValue(positional[1]) {
			return true
		}
	}
	return false
}

// requestConstructorBodyMutating reports whether any Request(...) call in
// text carries a body, as a top-level data= keyword or as the second
// positional argument of a urllib-style constructor. The argument list is
// scanned with nesting and quoted strings tracked, so a data= inside the
// URL query string is not a body and a data= after a nested URL-building
// call is not missed.
func requestConstructorBodyMutating(text string) bool {
	for _, loc := range requestConstructorCallRe.FindAllStringIndex(text, -1) {
		if oneLinerMatchIsPrinted(text, loc) {
			continue
		}
		args := splitCallArgs(text, loc[1]-1)
		var positional []string
		for _, arg := range args {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" {
				continue
			}
			if m := requestKeywordArgRe.FindStringSubmatchIndex(trimmed); m != nil {
				if trimmed[m[2]:m[3]] == "data" && !isNoBodyValue(strings.TrimSpace(trimmed[m[1]-1:])) {
					return true
				}
				continue
			}
			positional = append(positional, trimmed)
		}
		if len(positional) >= 2 && positionalBodyMutating(text, loc[0], positional[0], positional[1]) {
			return true
		}
	}
	return false
}

// splitCallArgs splits the argument list whose opening parenthesis is at
// text[open] into its top-level arguments. Nested calls, brackets, dicts
// and quoted strings (including triple-quoted) never split an argument,
// so Request(f(g(x)), data=body) yields the URL expression and the data=
// keyword as separate arguments. Comments are removed from the returned
// arguments: a comment between arguments belongs to neither, and leaving
// its text at the head of the next argument hides a data= keyword from
// the anchored matcher. A hash inside a quoted string is fragment text
// and stays. An unbalanced list is scanned to the end of the text, so a
// truncated call still exposes the arguments it has.
func splitCallArgs(text string, open int) []string {
	var args []string
	depth := 0
	start := open + 1
	var quote byte
	triple := false
	for i := open; i < len(text); i++ {
		b := text[i]
		if quote != 0 {
			switch {
			case b == '\\':
				i++
			case triple && b == quote && i+2 < len(text) && text[i+1] == quote && text[i+2] == quote:
				quote = 0
				triple = false
				i += 2
			case !triple && b == quote:
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
			if i+2 < len(text) && text[i+1] == b && text[i+2] == b {
				triple = true
				i += 2
			}
		case '#':
			// A comment runs to the end of the line; its quotes and
			// commas are not argument syntax.
			for i < len(text) && text[i] != '\n' {
				i++
			}
			i--
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return append(args, stripArgComments(text[start:i]))
			}
		case ',':
			if depth == 1 {
				args = append(args, stripArgComments(text[start:i]))
				start = i + 1
			}
		}
	}
	return append(args, stripArgComments(text[start:]))
}

// stripArgComments removes hash comments from one argument, keeping the
// newline that ends each comment, and removes backslash-newline line
// continuations outside quotes: a continuation between arguments is not
// part of the next argument, and leaving its backslash at the head of
// that argument hides a data= keyword from the anchored matcher, while
// data=None after one stops reading as the no-body form. Quoted strings,
// including triple-quoted ones, are copied whole, so a hash in a URL
// fragment stays fragment text and a continuation inside a quoted
// string stays quoted content. The argument scan has already skipped
// comments for splitting; this keeps their text out of the argument the
// keyword matcher reads.
func stripArgComments(arg string) string {
	if !strings.Contains(arg, "#") && !strings.Contains(arg, "\\\n") && !strings.Contains(arg, "\\\r\n") {
		return arg
	}
	var out strings.Builder
	var quote byte
	triple := false
	for i := 0; i < len(arg); i++ {
		b := arg[i]
		if quote != 0 {
			out.WriteByte(b)
			switch {
			case b == '\\' && i+1 < len(arg):
				i++
				out.WriteByte(arg[i])
			case triple && b == quote && i+2 < len(arg) && arg[i+1] == quote && arg[i+2] == quote:
				out.WriteString(arg[i+1 : i+3])
				i += 2
				quote = 0
				triple = false
			case !triple && b == quote:
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
			out.WriteByte(b)
			if i+2 < len(arg) && arg[i+1] == b && arg[i+2] == b {
				triple = true
				out.WriteString(arg[i+1 : i+3])
				i += 2
			}
		case '\\':
			// A line continuation joins the two lines, so it
			// leaves nothing behind, not even a space: it can
			// split the data keyword itself.
			if i+1 < len(arg) && arg[i+1] == '\n' {
				i++
				continue
			}
			if i+2 < len(arg) && arg[i+1] == '\r' && arg[i+2] == '\n' {
				i += 2
				continue
			}
			out.WriteByte(b)
		case '#':
			for i < len(arg) && arg[i] != '\n' {
				i++
			}
			if i < len(arg) {
				out.WriteByte('\n')
			}
		default:
			out.WriteByte(b)
		}
	}
	return out.String()
}

// positionalBodyMutating reports whether a two-positional-argument
// Request(first, second) is a urllib constructor carrying second as its
// body, rather than a requests constructor carrying (method, url). The
// qualifier and the imports are the evidence; a literal URL first can
// only be urllib, and a literal bytes, dict or list second can only be a
// body. With no evidence either way, only names that spell the urllib
// shape (a URL-like first argument and a body-like second) count, so an
// unqualified Request(method, url) stays a read.
func positionalBodyMutating(text string, callStart int, first, second string) bool {
	if isNoBodyValue(second) {
		return false
	}
	qualifier := callQualifier(text, callStart)
	switch constructorKind(text, qualifier) {
	case "urllib":
		return true
	case "requests":
		return false
	}
	if isQuotedURL(first) {
		return true
	}
	if isQuotedLiteral(first) {
		// A quoted non-URL first argument is a method string.
		return false
	}
	if isLiteralBody(second) {
		return true
	}
	return isURLLikeArg(first) && isBodyLikeArg(second)
}

// callQualifier returns the dotted name a Request call hangs off, without
// the trailing dot: "u" for u.Request, "urllib.request" for the full
// spelling, "" for a bare Request.
func callQualifier(text string, callStart int) string {
	i := callStart
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	if i == 0 || text[i-1] != '.' {
		return ""
	}
	end := i - 1
	start := end
	for start > 0 && (isIdentifierByte(text[start-1]) || text[start-1] == '.') {
		start--
	}
	return text[start:end]
}

// constructorKind decides which library a Request call belongs to from
// its qualifier and the script's imports. It returns "urllib", "requests"
// (requests and httpx share the (method, url) shape), or "" when the text
// does not say.
func constructorKind(text, qualifier string) string {
	root := qualifier
	if i := strings.IndexByte(root, '.'); i >= 0 {
		root = root[:i]
	}
	switch root {
	case "urllib":
		return "urllib"
	case "requests", "httpx":
		return "requests"
	}
	if qualifier != "" {
		if aliasImported(text, urllibAliasRe, root) {
			return "urllib"
		}
		if aliasImported(text, requestsAliasRe, root) {
			return "requests"
		}
		if qualifier == "request" && strings.Contains(text, "from urllib import request") {
			return "urllib"
		}
		return ""
	}
	// A bare Request is whichever library imported the name. If both did,
	// the later import wins in Python and the text does not settle it
	// here, so neither is credited.
	urllib := strings.Contains(text, "from urllib.request import Request") ||
		strings.Contains(text, "from urllib import Request")
	requests := strings.Contains(text, "from requests import Request") ||
		strings.Contains(text, "from httpx import Request")
	switch {
	case urllib && !requests:
		return "urllib"
	case requests && !urllib:
		return "requests"
	}
	return ""
}

func aliasImported(text string, re *regexp.Regexp, name string) bool {
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		for _, group := range m[1:] {
			if group == name {
				return true
			}
		}
	}
	return false
}

// isNoBodyValue reports whether an argument value is the explicit
// no-body form. urllib sends a GET only when data is the Python
// constant None. Every other spelling, nil, null, NONE, false and the
// rest, is an ordinary identifier in Python and can hold the bytes of
// a POST body, so it counts as a body.
func isNoBodyValue(value string) bool {
	return strings.TrimSpace(value) == "None"
}

// isQuotedLiteral reports whether the argument is a quoted string, with
// an optional Python prefix such as b or r.
func isQuotedLiteral(arg string) bool {
	i := 0
	for i < len(arg) && i < 2 && strings.IndexByte("bBrRfFuU", arg[i]) >= 0 {
		i++
	}
	return i < len(arg) && (arg[i] == '"' || arg[i] == '\'')
}

func isQuotedURL(arg string) bool {
	if !isQuotedLiteral(arg) {
		return false
	}
	i := strings.IndexAny(arg, "\"'")
	rest := strings.ToLower(strings.TrimLeft(arg[i:], "\"'"))
	return strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://")
}

// isLiteralBody reports whether the argument is a literal that can only
// be a request body in second position: bytes, a dict or a list is never
// the URL of a requests constructor.
func isLiteralBody(arg string) bool {
	if strings.HasPrefix(arg, "{") || strings.HasPrefix(arg, "[") {
		return true
	}
	return len(arg) > 1 && (arg[0] == 'b' || arg[0] == 'B') && (arg[1] == '"' || arg[1] == '\'')
}

// argName reduces an argument to the identifier it is named by: the last
// component of a dotted name, or the callee of a call expression.
func argName(arg string) string {
	name := arg
	if i := strings.IndexByte(name, '('); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(name))
}

func isURLLikeArg(arg string) bool {
	name := argName(arg)
	switch name {
	case "url", "uri", "endpoint", "href", "target", "link":
		return true
	}
	return strings.Contains(name, "_url") || strings.Contains(name, "url_") ||
		strings.Contains(name, "_uri") || strings.Contains(name, "uri_") ||
		strings.Contains(name, "_endpoint") || strings.Contains(name, "endpoint_")
}

func isBodyLikeArg(arg string) bool {
	name := argName(arg)
	switch name {
	case "body", "data", "payload", "form", "json", "xml", "encode", "dumps":
		return true
	}
	return strings.Contains(name, "body") || strings.Contains(name, "payload") ||
		strings.Contains(name, "_data") || strings.Contains(name, "data_") ||
		strings.Contains(name, "encode") || strings.Contains(name, "serialize")
}
