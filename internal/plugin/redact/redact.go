// Package redact masks credentials and personal data before captured
// traffic leaves the plugin in a report. Over-redaction is preferred to
// leaking a live secret.
package redact

import "regexp"

type rule struct {
	re   *regexp.Regexp
	repl string
}

var rules = []rule{
	// Private key blocks first: their body must never be partially matched.
	{
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		repl: "[REDACTED PRIVATE KEY]",
	},
	// Sensitive header lines: keep the header name, drop the value.
	{
		re:   regexp.MustCompile(`(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|token)\s*:\s*[^\r\n]*`),
		repl: "$1: [REDACTED]",
	},
	// key=value / "key": "value" in JSON, form bodies and query strings.
	{
		re:   regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|session[_-]?id|sessionid|authorization|cookie|otp|one[_-]?time[_-]?code)["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;}\]\r\n]+)`),
		repl: "${1}[REDACTED]",
	},
	// JWTs anywhere.
	{
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		repl: "[REDACTED JWT]",
	},
	// Remaining bearer/basic credentials.
	{
		re:   regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`),
		repl: "$1 [REDACTED]",
	},
	// Cloud and service keys.
	{
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		repl: "[REDACTED ACCESS KEY]",
	},
	{
		re:   regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		repl: "[REDACTED API KEY]",
	},
	// PRC mainland ID card numbers (18 chars, last may be X).
	{
		re:   regexp.MustCompile(`\b\d{17}[\dXx]\b`),
		repl: "[REDACTED ID]",
	},
	// PRC mainland mobile numbers (exactly 11 digits).
	{
		re:   regexp.MustCompile(`\b1[3-9]\d{9}\b`),
		repl: "[REDACTED PHONE]",
	},
}

// Text returns s with credentials, tokens and personal identifiers masked.
func Text(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// Headers redacts only header-like lines; used where a full body pass would
// mangle binary or minified content unnecessarily.
func Headers(s string) string {
	s = rules[1].re.ReplaceAllString(s, rules[1].repl)
	s = rules[4].re.ReplaceAllString(s, rules[4].repl)
	return s
}
