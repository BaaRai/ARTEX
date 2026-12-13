package config

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

// Bare credential shapes that Redact's URL/keyword masking cannot see: a
// key interpolated into a log line or an upstream error body is neither a
// URL nor a password= keyword. These patterns are deliberately narrow
// (named provider prefixes and auth-scheme tokens) so ordinary prose and
// identifiers survive.
var (
	secretKVRe = regexp.MustCompile(`(?i)\b(["']?(?:api[_-]?key|x-api-key)["']?)(\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;&]+)`)
	// Query-string credential params in free text (logs, echoed URLs).
	secretQueryRe = regexp.MustCompile(`(?i)([?&](?:token|access_token|key|secret|password|passwd|api_key|auth|session_key)=)[^&\s]*`)
	bearerTokRe   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	bareKeyRes    = []*regexp.Regexp{
		regexp.MustCompile(`\bnvapi-[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
	}
)

// RedactSecrets replaces exact secret values and known credential shapes
// in free text. It is the sink-side scrubber for log lines, stored error
// strings and API error responses, where a provider error may echo the
// credential it was sent. Exact values are replaced first (covers short
// or unusually-shaped keys), then the shape patterns above.
func RedactSecrets(text string, exact ...string) string {
	for _, secret := range exact {
		if secret == "" {
			continue
		}
		// Exact value plus its common encodings: a gateway echoing the
		// credential base64/hex/URL-escaped must not slip past.
		forms := []string{
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			base64.URLEncoding.EncodeToString([]byte(secret)),
			base64.RawURLEncoding.EncodeToString([]byte(secret)),
			hex.EncodeToString([]byte(secret)),
			url.QueryEscape(secret),
		}
		for _, form := range forms {
			if form != "" {
				text = strings.ReplaceAll(text, form, "[redacted]")
			}
		}
	}
	// **** matches redactDSN's query-param masking convention.
	text = secretQueryRe.ReplaceAllString(text, "${1}****")
	// Preserve an existing **** mask (config.Redact's DSN masking already
	// ran): only replace live values.
	text = secretKVRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := secretKVRe.FindStringSubmatch(m)
		if len(sub) == 4 && strings.Trim(sub[3], "*") == "" && sub[3] != "" {
			return m
		}
		if len(sub) == 4 {
			return sub[1] + sub[2] + "[redacted]"
		}
		return "[redacted]"
	})
	text = bearerTokRe.ReplaceAllString(text, "${1} [redacted]")
	for _, re := range bareKeyRes {
		text = re.ReplaceAllString(text, "[redacted]")
	}
	return text
}
