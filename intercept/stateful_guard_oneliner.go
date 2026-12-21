package intercept

import "regexp"

// mutatingOneLinerRe matches the language one-liners whose HTTP client is
// neither curl, wget nor HTTPie, and which therefore never reach the per-client
// method and body flags: PHP's curl extension, Ruby's Net::HTTP and Perl's
// HTTP::Request. A mutating request sent from one of them must take the per-host
// mutation lease like any other mutation; without this pattern the command was
// classified read-only and could run beside another intent's mutation of the
// same stateful host.
//
// The pattern stays on the forms that can only be a mutation:
//   - CURLOPT_POST, CURLOPT_PUT and CURLOPT_UPLOAD switch a method on, so they
//     count only with a true value: curl_setopt($c, CURLOPT_POST, false) leaves
//     the request a GET. CURLOPT_POSTFIELDS always sets a body, so it counts
//     whatever the value (a null is the only false case, and taking the lease
//     for it is the safe direction);
//   - CURLOPT_CUSTOMREQUEST is the generic method override, so it counts only
//     when it carries a mutating method (a php -r that sets GET stays a read);
//   - Net::HTTP::Post/Put/Patch/Delete are the mutating request classes;
//   - HTTP::Request->new(POST => …) and its PUT/PATCH/DELETE counterparts build
//     a mutating request, while the GET form does not.
var mutatingOneLinerRe = regexp.MustCompile(`(?i)(?:CURLOPT_POSTFIELDS\s*,|CURLOPT_(?:POST|PUT|UPLOAD)\s*,\s*(?:1|true)\b|CURLOPT_CUSTOMREQUEST\s*,\s*["']?(?:POST|PUT|PATCH|DELETE)\b|Net::HTTP::(?:Post|Put|Patch|Delete)\b|HTTP::Request->new\s*\(\s*["']?(?:POST|PUT|PATCH|DELETE)\b)`)

// oneLinerMatchOutsideLiterals reports whether text names a mutating client call
// outside its string literals. A one-liner that only prints documentation is a
// read: php -r 'echo "CURLOPT_POSTFIELDS, the body flag";' names the option
// inside a literal, while a real call names it in code.
//
// maxLiteralDepth is 0 for a program payload, whose outer quoting the shell
// parser has already removed, and 1 for a rendered command line, where the
// program itself sits inside the shell's quotes.
func oneLinerMatchOutsideLiterals(text string, maxLiteralDepth int) bool {
	for _, loc := range mutatingOneLinerRe.FindAllStringIndex(text, -1) {
		if literalDepthAt(text, loc[0]) <= maxLiteralDepth {
			return true
		}
	}
	return false
}

// literalDepthAt returns how many string literals are open at pos in s. Quotes
// nest, so the double quotes of a documentation line printed from a single
// quoted one-liner count as a second level, and a backslash escapes the next
// byte inside a run.
func literalDepthAt(s string, pos int) int {
	var open []byte
	for i := 0; i < pos && i < len(s); i++ {
		c := s[i]
		if n := len(open); n > 0 {
			switch c {
			case '\\':
				i++
			case open[n-1]:
				open = open[:n-1]
			case '\'', '"', '`':
				open = append(open, c)
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			open = append(open, c)
		}
	}
	return len(open)
}
