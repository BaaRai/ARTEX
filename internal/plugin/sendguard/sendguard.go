// Package sendguard is the first gate of the request-sending pipeline: hard
// rules that refuse anything outside the authorization boundary, any
// destructive/post-exploitation payload, or any state-changing write against
// high-risk business endpoints. It runs before agent self-check and before
// out-of-band human CLI approval; a blocker can never be overridden.
package sendguard

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/internal/plugin/scope"
)

// Header is one request header line.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Request is the exact request the operator wants to send.
type Request struct {
	Method  string
	URL     string
	Headers []Header
	Body    []byte
}

// Risk is the informational severity shown at the approval step.
type Risk string

// Risk levels.
const (
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

// Limits bounds what may be sent at all.
type Limits struct {
	MaxBodyBytes int
	MaxHeaders   int
}

// DefaultLimits are deliberately small: a single manual verification request,
// never a scanner payload.
func DefaultLimits() Limits {
	return Limits{MaxBodyBytes: 64 << 10, MaxHeaders: 50}
}

// Verdict is the rule-gate outcome.
type Verdict struct {
	Allowed  bool     `json:"allowed"`
	Risk     Risk     `json:"risk"`
	Blockers []string `json:"blockers,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Methods that may pass at all. DELETE/TRACE/CONNECT are always refused.
var allowedMethods = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true,
	"POST": true, "PUT": true, "PATCH": true,
}

// Payloads that cross universal SRC / legal red lines regardless of context:
// database mutation/destruction, file writes, OS command execution, shells,
// post-exploitation host file reads, and resource-exhaustion / DoS primitives.
var destructivePatterns = []*regexp.Regexp{
	// Database mutation, schema alteration, file write/read, privilege escalation
	regexp.MustCompile(`(?i)\b(drop\s+(table|database|schema|index)|truncate\s+table|alter\s+(table|user|role)|delete\s+from\s+\w+|update\s+\w+\s+set\b|insert\s+into\s+\w+|replace\s+into\s+\w+|grant\s+all|revoke\s+all|into\s+(outfile|dumpfile)|load_file\s*\(|xp_cmdshell|copy\s+.+\s+to\s+program)\b`),
	// DoS / timing / resource exhaustion
	regexp.MustCompile(`(?i)\b(pg_sleep\s*\(|sleep\s*\(\s*\d+|waitfor\s+delay|benchmark\s*\()`),
	// Destructive OS commands, command execution, reverse shells, webshells, host reads
	regexp.MustCompile(`(?i)(\brm\s+-rf\b|\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b|\bhalt\b)`),
	regexp.MustCompile(`(?i)(\|\s*(sh|bash|zsh)\b|;\s*(sh|bash|zsh)\b|/bin/(sh|bash)\b|bash\s+-c\b|cmd\.exe\b|powershell(\.exe)?\b|/dev/tcp/|\bnc\s+-[a-z]*e\b)`),
	regexp.MustCompile(`(?i)(\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash)\b)`),
	regexp.MustCompile(`(?i)(__import__\s*\(|os\.system\s*\(|subprocess\.(run|popen|call)\s*\(|runtime\.getruntime\s*\(|\b(shell_exec|passthru|proc_open|popen)\s*\()`),
	regexp.MustCompile(`(?i)(/etc/passwd|/etc/shadow)`),
}

// Endpoints where automated/tool-driven calls are categorically forbidden
// (OTP/SMS/email/captcha abuse) regardless of HTTP method.
var forbiddenEndpointPath = regexp.MustCompile(`(?i)(^|[/_.-])(sms|otp|captcha|verify[-_]?code|send[-_]?code|email[-_]?code|phone[-_]?code|auth[-_]?code)($|[/_.-])`)

// High-consequence business paths where state-changing requests (POST/PUT/PATCH)
// are hard-blocked to prevent unauthorized login, password/permission changes,
// production data mutation, financial impact, or bulk ticket/form submission.
var forbiddenWritePath = regexp.MustCompile(`(?i)(^|[/_.-])(login|signin|sign-in|password|passwd|reset|delete|remove|destroy|drop|payment|pay|checkout|wallet|transfer|withdraw|refund|order|grant|role|permission|ticket|submit)($|[/_.-])`)

// Sensitive paths raise the risk tier on read-only requests as well.
var sensitivePath = regexp.MustCompile(`(?i)(admin|login|password|reset|payment|checkout|wallet|transfer|role|permission|delete|remove|invite|export|user|account)`)

// Check applies every hard rule across URL (raw + decoded), headers and body.
// A request passes only when it is strictly in scope, uses an allowed method
// and scheme, respects size limits, avoids forbidden endpoints/writes, and
// carries no destructive/post-exploitation payload.
func Check(req Request, matcher *scope.Matcher, limits Limits) Verdict {
	if limits.MaxBodyBytes <= 0 || limits.MaxHeaders <= 0 {
		limits = DefaultLimits()
	}
	var v Verdict
	block := func(format string, args ...any) { v.Blockers = append(v.Blockers, fmt.Sprintf(format, args...)) }

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	readOnlyMethod := method == "GET" || method == "HEAD" || method == "OPTIONS"
	if method == "" {
		block("method is required")
	} else if !allowedMethods[method] {
		block("method %s is not allowed: only GET, HEAD, OPTIONS, POST, PUT, PATCH may be sent (destructive methods never)", method)
	}

	raw := strings.TrimSpace(req.URL)
	var parsedURL *url.URL
	if raw == "" {
		block("url is required")
	} else {
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			block("url does not parse: %v", err)
		} else {
			parsedURL = u
			if u.Scheme != "http" && u.Scheme != "https" {
				block("scheme %q is not allowed: only http and https", u.Scheme)
			}
			if u.User != nil {
				block("url must not embed credentials (user:pass@host)")
			}
			if u.Hostname() == "" {
				block("url has no host")
			}
		}
		verdict := matcher.Check(raw)
		if verdict.Status != scope.InScope {
			block("target is %s (%s); only in_scope targets may be contacted", verdict.Status, verdict.Reason)
		}
	}

	if parsedURL != nil {
		pathLower := parsedURL.Path
		if decodedPath, err := url.PathUnescape(pathLower); err == nil {
			pathLower = decodedPath
		}
		if loc := forbiddenEndpointPath.FindString(pathLower); loc != "" {
			block("endpoint path %q is forbidden (SMS/OTP/captcha/verification endpoints may never be called by tools)", strings.Trim(loc, "/_.-"))
		}
		if !readOnlyMethod && method != "" {
			if loc := forbiddenWritePath.FindString(pathLower); loc != "" {
				block("state-changing %s on sensitive path %q is forbidden (prevents unauthorized login, data/account modification or financial impact)", method, strings.Trim(loc, "/_.-"))
			}
		}
		// Scan raw and decoded URL query/path for destructive payloads too.
		urlCandidates := []string{raw}
		if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
			urlCandidates = append(urlCandidates, dec)
		}
		for _, cand := range urlCandidates {
			if match := matchDestructive(cand); match != "" {
				block("url matches a destructive/prohibited pattern (%q)", match)
				break
			}
		}
	}

	if len(req.Headers) > limits.MaxHeaders {
		block("%d headers exceeds the limit of %d", len(req.Headers), limits.MaxHeaders)
	}
	for _, h := range req.Headers {
		if !validHeaderName(h.Name) {
			block("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n") {
			block("header %q contains a newline (request splitting)", h.Name)
		}
		if match := matchDestructive(h.Value); match != "" {
			block("header %q matches a destructive/prohibited pattern (%q)", h.Name, match)
		}
	}
	if len(req.Body) > limits.MaxBodyBytes {
		block("body is %d bytes, over the %d-byte limit", len(req.Body), limits.MaxBodyBytes)
	}
	body := string(req.Body)
	if match := matchDestructive(body); match != "" {
		block("body matches a destructive/prohibited pattern (%q)", match)
	} else if dec, err := url.QueryUnescape(body); err == nil && dec != body {
		if match := matchDestructive(dec); match != "" {
			block("decoded body matches a destructive/prohibited pattern (%q)", match)
		}
	}

	// Informational risk for the human approval step.
	v.Risk = RiskLow
	if !readOnlyMethod {
		v.Risk = RiskMedium
	}
	if len(req.Body) > 0 {
		v.Risk = RiskMedium
	}
	if sensitivePath.MatchString(raw) && v.Risk != RiskLow {
		v.Risk = RiskHigh
	}
	for _, h := range req.Headers {
		switch strings.ToLower(h.Name) {
		case "authorization", "cookie", "x-api-key", "proxy-authorization":
			v.Warnings = append(v.Warnings, "carries credentials ("+h.Name+"): ensure you ONLY use your own test account and stop immediately on any third-party data")
			if v.Risk == RiskLow {
				v.Risk = RiskMedium
			}
		}
	}
	if !readOnlyMethod {
		v.Warnings = append(v.Warnings, "state-changing method: verify this will NOT alter production or other users' data")
	}
	if v.Risk == RiskHigh {
		v.Warnings = append(v.Warnings, "sensitive path: highest risk tier — review every byte before approving")
	}

	v.Allowed = len(v.Blockers) == 0
	return v
}

func matchDestructive(s string) string {
	for _, re := range destructivePatterns {
		if loc := re.FindString(s); loc != "" {
			return loc
		}
	}
	return ""
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
