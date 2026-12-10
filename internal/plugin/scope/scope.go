// Package scope enforces the authorization boundary of an SRC program:
// which hosts and URLs may be touched, which are forbidden, and which belong
// to a vendor that does not accept reports. Matching is fail-closed.
package scope

import (
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/internal/plugin/store"
)

// Verdict values.
const (
	InScope       = "in_scope"
	OutOfScope    = "out_of_scope"
	IgnoredVendor = "ignored_vendor"
)

// Verdict is the result of checking one URL.
type Verdict struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
	RuleID int64  `json:"rule_id,omitempty"`
	URL    string `json:"url"`
	Host   string `json:"host"`
}

// Matcher checks URLs against a project's rules. Precedence is
// deny > ignored_vendor > allow, and anything unmatched is out of scope.
type Matcher struct{ rules []store.ScopeRule }

// New builds a matcher from a project's rules.
func New(rules []store.ScopeRule) *Matcher { return &Matcher{rules: rules} }

// Check evaluates rawURL. When the project has no allow rules at all the
// result is out of scope: an empty allowlist authorizes nothing.
func (m *Matcher) Check(rawURL string) Verdict {
	rawURL = strings.TrimSpace(rawURL)
	u, err := parseTarget(rawURL)
	if err != nil {
		return Verdict{Status: OutOfScope, Reason: "unparseable target: " + err.Error(), URL: rawURL}
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	full := strings.ToLower(u.Scheme + "://" + u.Host + u.EscapedPath())
	if u.RawQuery != "" {
		full += "?" + u.RawQuery
	}

	hasAllow := false
	// 1. explicit denies win over everything
	for _, r := range m.rules {
		switch r.RuleType {
		case "deny_domain":
			if hostMatch(host, r.Pattern) {
				return Verdict{Status: OutOfScope, Reason: "denied by rule: " + reasonOr(r, "vendor blacklist"), RuleID: r.ID, URL: rawURL, Host: host}
			}
		case "deny_path":
			if pathMatch(path, r.Pattern) {
				return Verdict{Status: OutOfScope, Reason: "denied path " + r.Pattern + ": " + reasonOr(r, "forbidden path"), RuleID: r.ID, URL: rawURL, Host: host}
			}
		}
	}
	// 2. vendor blacklist: not collected even when technically reachable
	for _, r := range m.rules {
		if r.RuleType == "ignored_vendor" && hostMatch(host, r.Pattern) {
			return Verdict{Status: IgnoredVendor, Reason: "vendor does not accept reports: " + reasonOr(r, r.Pattern), RuleID: r.ID, URL: rawURL, Host: host}
		}
	}
	// 3. allow rules authorize
	for _, r := range m.rules {
		switch r.RuleType {
		case "allow_domain":
			hasAllow = true
			if hostMatch(host, r.Pattern) {
				return Verdict{Status: InScope, Reason: "allowed by domain rule " + r.Pattern, RuleID: r.ID, URL: rawURL, Host: host}
			}
		case "allow_url":
			hasAllow = true
			p := strings.ToLower(strings.TrimSpace(r.Pattern))
			if strings.HasPrefix(full, p) || strings.HasPrefix(strings.ToLower(u.Scheme+"://"+u.Host+path), p) {
				return Verdict{Status: InScope, Reason: "allowed by URL rule " + r.Pattern, RuleID: r.ID, URL: rawURL, Host: host}
			}
		}
	}
	if hasAllow {
		return Verdict{Status: OutOfScope, Reason: "host does not match any allow rule", URL: rawURL, Host: host}
	}
	return Verdict{Status: OutOfScope, Reason: "project has no allow rules: nothing is authorized", URL: rawURL, Host: host}
}

func reasonOr(r store.ScopeRule, def string) string {
	if strings.TrimSpace(r.Reason) != "" {
		return r.Reason
	}
	return def
}

// parseTarget accepts URLs with or without a scheme, and bare hosts.
func parseTarget(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	return url.Parse(raw)
}

// hostMatch reports whether host is pattern or a subdomain of it.
func hostMatch(host, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimPrefix(p, "*.")
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return false
	}
	return host == p || strings.HasSuffix(host, "."+p)
}

// pathMatch treats the pattern as a path prefix.
func pathMatch(path, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	return strings.HasPrefix(path, p)
}
