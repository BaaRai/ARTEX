package server

import (
	"net"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reOperatorHost = regexp.MustCompile(`(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::[0-9]{1,5})?(?:/[^\s"'<>]*)?`)
	reOperatorIP   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
)

// operatorScopeTargets extracts explicit hosts from operator-typed task text.
// Apex domains approve as root_domain (covers subdomains); a typed subdomain
// approves only itself. File-like names (x.py, y.json) and version strings are
// skipped via a TLD sanity check against common extensions.
func operatorScopeTargets(name, description, goal string, rules []db.TaskInterceptRuleInput, creds []taskCredentialReq) [][2]string {
	seen := map[string]bool{}
	var out [][2]string
	add := func(kind, value string) {
		key := kind + ":" + value
		if value == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, [2]string{kind, value})
	}
	addHost := func(host string) {
		host = db.DomainKey(strings.Trim(host, ".,;:()[]{}<>\"'"))
		if host == "" || net.ParseIP(host) != nil {
			if net.ParseIP(host) != nil {
				add("ip", host)
			}
			return
		}
		parts := strings.Split(host, ".")
		tld := parts[len(parts)-1]
		switch tld {
		case "py", "js", "ts", "json", "md", "txt", "go", "php", "html", "css", "png", "jpg", "svg", "zip", "tar", "gz", "log", "sql", "yml", "yaml", "toml", "sh", "exe", "dll":
			return
		}
		root, isApex := db.RootDomain(host)
		if isApex || root == host {
			add("root_domain", host)
		} else {
			add("subdomain", host)
		}
	}
	text := name + "\n" + description + "\n" + goal
	for _, m := range reOperatorHost.FindAllStringSubmatch(text, -1) {
		addHost(m[1])
	}
	for _, ip := range reOperatorIP.FindAllString(text, -1) {
		if net.ParseIP(ip) != nil {
			add("ip", ip)
		}
	}
	for _, r := range rules {
		if r.Enabled && r.Action == "allow" {
			addHost(strings.TrimPrefix(r.Pattern, "*."))
		}
	}
	for _, c := range creds {
		addHost(c.Domain)
	}
	return out
}
