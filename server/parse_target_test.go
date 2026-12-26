package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://juiceshop:3000, then report.", "http", "juiceshop", 3000},
		{"Assess http://juiceshop:3000.", "http", "juiceshop", 3000},
		{"Scope: http://juiceshop:3000; nothing else", "http", "juiceshop", 3000},
		{"The lab (http://juiceshop:3000) is ours", "http", "juiceshop", 3000},
		{"Test https://app.example.com:8080, only the API", "https", "app.example.com", 8080},
		{"Target is https://example.com.", "https", "example.com", 443},
		{"Start at https://example.com/login?next=/a, then pivot", "https", "example.com", 443},
		{"http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Assess http://juiceshop.", "http", "juiceshop", 80},
		{"Assess http://10.0.0.5.", "http", "10.0.0.5", 80},
		{"Assess http://juiceshop:3000。", "http", "juiceshop", 3000},
		{"Assess “http://juiceshop:3000”", "http", "juiceshop", 3000},
		{"See https://en.wikipedia.org/wiki/Foo_(bar).", "https", "en.wikipedia.org", 443},
		{"(https://en.wikipedia.org/wiki/Foo_(bar))", "https", "en.wikipedia.org", 443},
		{"http://[::1]", "http", "::1", 80},
		{"http://[::1]:8080", "http", "::1", 8080},
		{"Assess http://[fd00::10].", "http", "fd00::10", 80},
		{"[http://[::1]:8080]", "http", "::1", 8080},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestGoalHostWithIPv4PrefixIsNotTheIP(t *testing.T) {
	cases := []struct{ target, host, targetURL string }{
		{"10.0.0.1.nip.io:8080", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// With one label after the address, a port or a path shows that it is a host.
		{"10.0.0.1.com:8080", "10.0.0.1.com", "http://10.0.0.1.com:8080"},
		{"10.0.0.1.com:8080/login", "10.0.0.1.com", "http://10.0.0.1.com:8080/login"},
		// An IP named after the host is not the target.
		{"10.0.0.1.nip.io:8080 and 10.0.0.2", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// An IP in the path of that host is not the target.
		{"10.0.0.1.nip.io:8080/192.168.1.5", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080/192.168.1.5"},
		{"10.0.0.1.api.xn--p1ai:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
		{"10.0.0.1.api.XN--P1AI:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
	}
	for _, c := range cases {
		goal := "Audit " + c.target + " for SQL injection"
		if scheme, host, port, ok := parseTarget(goal); !ok || scheme != "http" || host != c.host || port != 8080 {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (http, %s, 8080, true)", goal, scheme, host, port, ok, c.host)
		}
		if kind, value, u, ok := parseInitialGoalTarget(goal, nil, false); !ok || kind != "subdomain" || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (subdomain, %s, %s, true)", goal, kind, value, u, ok, c.host, c.targetURL)
		}
	}
}

// A long dotted run must be scanned once, not once per IPv4 match in it. The
// linear scan takes milliseconds; the quadratic one takes far over the limit.
func TestGoalLongDottedRunIsLinear(t *testing.T) {
	host := strings.Repeat("1.1.1.1.", 32<<10) + "nip.io"
	start := time.Now()
	if _, got, port, ok := parseTarget(host + ":8080"); !ok || got != host || port != 8080 {
		t.Errorf("parseTarget: got a %d-byte host, port %d, %v; want the full %d-byte host on 8080", len(got), port, ok, len(host))
	}
	if kind, got, _, ok := parseInitialGoalTarget(host+":8080", nil, false); !ok || kind != "subdomain" || got != host {
		t.Errorf("parseInitialGoalTarget: got kind %q, a %d-byte host, %v; want the full %d-byte host", kind, len(got), ok, len(host))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("parsing a %d-byte goal took %v", len(host), d)
	}
}

func TestGoalTargetIPv4Controls(t *testing.T) {
	cases := []struct {
		text      string
		scheme    string
		host      string
		port      int
		kind      string
		targetURL string
	}{
		{"Audit 10.0.0.1 for SQL injection", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1:8080 for SQL injection", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit http://10.0.0.1/ for XSS", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1/"},
		{"Scan 10.0.0.1-10.0.0.20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1-20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1:8080-8090", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.Then report", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Read 10.0.0.1.md", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.2 and 10.0.0.1.nip.io", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2:8080 and example.com:9090", "http", "10.0.0.2", 8080, "ip", "http://10.0.0.2:8080"},
		// A match that ends inside a longer name is not a host.
		{"Audit 10.0.0.1.foo.com1", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com-2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com.c0m", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Mail bob@10.0.0.1.nip.io about 10.0.0.2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		// An invalid IP does not hide the domain after it.
		{"Audit 10.0.0.1.foo.notatld and 999.999.999.999 and example.com", "https", "example.com", 443, "subdomain", "https://example.com"},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
		kind, value, u, ok := parseInitialGoalTarget(c.text, nil, false)
		if !ok || kind != c.kind || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (%q, %q, %q, true)",
				c.text, kind, value, u, ok, c.kind, c.host, c.targetURL)
		}
	}
}

func TestParseTargetSkipsAndroidPackagesAndKeepsWebDomains(t *testing.T) {
	nonWebCases := []string{
		"Assess Android APK oversecured.ovaa for security vulnerabilities",
		"Audit b3nac.injuredandroid on emulator-5554",
		"Pentest jakhar.aseem.diva Android application",
		"Analyze com.insecureshop APK in /workspace/insecureshop.apk",
		"Analyze /workspace/ovaa.apk for hardcoded secrets",
		"Inspect package com.example.shop for exported activities",
		"Test Android app com.example.app deep links",
		"Check android:com.example.bank and content://com.example.bank.provider/users",
		"Launch oversecured.ovaa/.activities.WebViewActivity",
		"Inspect intent oversecured://ovaa.app/open",
	}
	for _, text := range nonWebCases {
		if scheme, host, port, ok := parseTarget(text); ok {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	webCases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess example.com for vulnerabilities", "https", "example.com", 443},
		{"Audit api.target.io endpoints", "https", "api.target.io", 443},
		{"Assess demo.github.io static site", "https", "demo.github.io", 443},
		{"Test http://app.local:8080/login", "http", "app.local", 8080},
		{"Test http://ctf.local/flag", "http", "ctf.local", 80},
		{"Test ctf.local challenges", "https", "ctf.local", 443},
		{"Test app.local:8080 directly", "http", "app.local", 8080},
		{"Assess Android app oversecured.ovaa against backend api.target.io", "https", "api.target.io", 443},
		{"Assess com.insecureshop with API https://shop.example.com/api", "https", "shop.example.com", 443},
	}
	for _, c := range webCases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestParseTargetForTaskRespectsAppScopeAndAndroidProfile(t *testing.T) {
	// Even when a package ID ends in a real ICANN gTLD (.shop, .app, .bank),
	// matching an app scope or running under android_apk must never seed it as
	// a web service/domain asset.
	appScopes := map[string]bool{
		"com.example.shop": true,
		"acme.mobile.app":  true,
	}
	for _, text := range []string{
		"Assess com.example.shop",
		"Assess acme.mobile.app",
		"Test oversecured.ovaa and com.insecureshop",
	} {
		if scheme, host, port, ok := parseTargetForTask(text, appScopes, false); ok {
			t.Errorf("parseTargetForTask(%q, appScopes, false) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	// Under android_apk profile (before app scopes may even be inserted), bare
	// reverse-DNS packages like com.example.shop are skipped, while explicit
	// backend URLs or real web domains are still parsed.
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop", nil, true); ok {
		t.Errorf("parseTargetForTask android_apk(%q) = (%q, %q, %d, true); want ok=false", "Assess com.example.shop", scheme, host, port)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend https://api.example.com", appScopes, true); !ok || scheme != "https" || host != "api.example.com" || port != 443 {
		t.Errorf("parseTargetForTask explicit backend = (%q, %q, %d, %v); want (https, api.example.com, 443, true)", scheme, host, port, ok)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend api.target.io", appScopes, true); !ok || scheme != "https" || host != "api.target.io" || port != 443 {
		t.Errorf("parseTargetForTask bare backend = (%q, %q, %d, %v); want (https, api.target.io, 443, true)", scheme, host, port, ok)
	}
}

func TestParseTargetPrefersURLOverIncidentalNames(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		// A path, a file or a product before the URL is not the target.
		{"Test SQLi on /login.php at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test SQLi on login.php at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Target login.do at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test admin/login.do at https://shop.example.com", "https", "shop.example.com", 443},
		{"Follow notes.md, then test http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test the ASP.NET login at https://shop.example.com", "https", "shop.example.com", 443},
		{"Mail admin@example.org, then test https://shop.example.com", "https", "shop.example.com", 443},
		{"Assess http://juiceshop:3000 and compare with example.com", "http", "juiceshop", 3000},
		// A URL on the named target is more precise than the bare name.
		{"Target example.com, start at https://app.example.com:8443/login", "https", "app.example.com", 8443},
		// An excluded name is not the target.
		{"Do not target example.org; test https://shop.example.com", "https", "shop.example.com", 443},
		{"Do not use https://docs.example.org; test https://shop.example.com", "https", "shop.example.com", 443},
		{"Do not brute force the login at https://shop.example.com", "https", "shop.example.com", 443},
		{"Do not brute force the login at https://shop.example.com; use https://docs.example.org for reference", "https", "shop.example.com", 443},
		{"Exclude a.example.org and https://b.example.org; test https://shop.example.com", "https", "shop.example.com", 443},
		{"Exclude https://a.example.org, https://b.example.org; test https://shop.example.com", "https", "shop.example.com", 443},
		{"Exclude a.example.org and b.example.org; test shop.example.com", "https", "shop.example.com", 443},
		{"Exclude *.example.org and test https://shop.example.com", "https", "shop.example.com", 443},
		// A limit on an action or a part, or a double negation, excludes no host.
		{"Do not test https://example.com/admin. Resolver https://dns.google", "https", "example.com", 443},
		{"Do not scan https://example.com at night; resolver https://dns.google", "https", "example.com", 443},
		{"Do not exclude https://example.com; resolver https://dns.google", "https", "example.com", 443},
		{"Do not scan example.com at night; report to ops.example.org", "https", "example.com", 443},
		{"Target example.com:8443; do not touch https://example.com/admin", "https", "example.com", 8443},
		// A name served from the URL, or a product, is not the target.
		{"Target example.com staging environment at https://staging.example.org", "https", "staging.example.org", 443},
		{"Target the staging.example.com login, hosted at https://shop.example.org", "https", "shop.example.org", 443},
		{"Target ASP.NET application https://shop.example.com", "https", "shop.example.com", 443},
		// A name the text calls the target wins over a later reference URL.
		{"Target 10.0.0.1.nip.io:8080; docs at https://docs.example.org", "http", "10.0.0.1.nip.io", 8080},
		{"Full pentest of *.example.co.th. Resolve names with DoH at https://dns.google/resolve.", "https", "example.co.th", 443},
		{"Target example.com; use https://crt.sh for OSINT", "https", "example.com", 443},
		{"Target 10.0.0.5:8080, check https://example.org later", "http", "10.0.0.5", 8080},
		// File names are skipped, longer names under the same TLDs are not.
		{"Read notes.md and report.pdf, then test example.com", "https", "example.com", 443},
		{"Test www.example.com.py", "https", "www.example.com.py", 443},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
	if _, h, _, ok := parseTarget("Summarise README.md and config.yml"); ok {
		t.Errorf("file names only: got target %q", h)
	}
}

// The URL of the target is also what the start-up fingerprint fetches.
func TestTargetCandidatesURLSpellings(t *testing.T) {
	for text, want := range map[string]string{
		"Test HTTP://app.example.com/x; docs at https://docs.example.org": "HTTP://app.example.com/x",
		"Test [https://app.example.com/x](https://app.example.com/x) now": "https://app.example.com/x",
		"Test [http://[::1]](x)": "http://[::1]",
		"Test http://[fe80::1%25eth0]/a or https://app.example.com/x": "https://app.example.com/x",
		"Test http://[fe80::1%25eth0]/a":                              "http://[fe80::1%25eth0]/a",
		"Test https://app.example.com/?a[0][1]=x":                     "https://app.example.com/?a[0][1]=x",
		"Do not test https://app.example.com/admin":                   "", // the host stays, the page is not fetched
	} {
		if c := targetCandidates(text, nil, false); len(c) == 0 || c[0].url != want {
			t.Errorf("targetCandidates(%q) = %+v, want %s first", text, c, want)
		}
	}
}

// A host that the text excludes is never a target, however long the list is and
// whether or not another target is named.
func TestExcludedHostIsNeverATarget(t *testing.T) {
	var long []string
	for i := range 40 {
		long = append(long, fmt.Sprintf("host%02d.example.com", i))
	}
	for text, want := range map[string]string{
		"Do not use https://docs.example.org; target shop.example.com":                              "shop.example.com",
		"Do not use https://docs.example.org/guide; target shop.example.com":                        "shop.example.com",
		"Don’t test https://docs.example.org, test https://shop.example.com":                        "shop.example.com",
		"Out of scope:\n- docs.example.org\n- www.example.org\n\nTarget: shop.example.com":          "shop.example.com",
		"docs.example.org is out of scope; test shop.example.com":                                   "shop.example.com",
		"https://a.example.org and https://b.example.org are out of scope. Test shop.example.com":   "shop.example.com",
		"docs.example.org (out of scope), shop.example.com":                                         "shop.example.com",
		"Test https://docs.example.org/x and shop.example.com. Do not use docs.example.org.":        "shop.example.com",
		"Do not test " + strings.Join(long, ", ") + "; test shop.example.org":                       "shop.example.org",
		"Exclude https://" + strings.Join(long, ", https://") + " and b.example.net; test 10.0.0.7": "10.0.0.7",
		"Do not test https://docs.example.org":                                                      "",
		"Test everything except example.com":                                                        "",
		"docs.example.org is out of scope":                                                          "",
		// A name glued to a URL ends where the URL starts.
		"Test 10.0.0.1.nip.iohttps://10.0.0.1.nip.io": "10.0.0.1.nip.io",
		// These exclude nothing.
		"shop.example.com is not out of scope":                                         "shop.example.com",
		"Test https://shop.example.com, out of scope: https://docs.example.org":        "shop.example.com",
		"Audit https://shop.example.com/a; https://shop.example.com/b is out of scope": "shop.example.com",
		"Audit https://shop.example.com and do not test the payment page":              "shop.example.com",
	} {
		c := targetCandidates(text, nil, false)
		if len(c) == 0 && want != "" || slices.ContainsFunc(c, func(c seedTarget) bool { return c.host != want }) {
			t.Errorf("targetCandidates(%q) = %+v, want only %q", text, c, want)
		}
		if _, host, _, ok := parseInitialGoalTarget(text, nil, false); ok && host != want {
			t.Errorf("parseInitialGoalTarget(%q) grants %s", text, host)
		}
	}
}

// A negating word directly before an exclusion excludes nothing.
func TestParseTargetNegatedExclusion(t *testing.T) {
	check := func(text, want string) {
		t.Helper()
		if _, host, _, _ := parseTarget(text); host != want {
			t.Errorf("parseTarget(%q) = %s, want %s", text, host, want)
		}
	}
	for _, cue := range []string{"not", "never", "don't", "not test", "except", "exclude", "excluded", "excluding", "avoid", "skip", "without", "out of scope"} {
		check(cue+" https://example.com; test https://shop.example.com", "shop.example.com")
		for _, neg := range []string{"no", "nothing is", "not", "never", "don't", "shouldn’t", "cannot", "avoid", "skip", "without", "except", "ไม่ต้อง", "อย่า", "不要"} {
			check(neg+" "+cue+" https://example.com; resolver https://dns.google", "example.com")
			check(neg+" "+cue+" example.com; report to ops.example.org", "example.com")
		}
	}
}

func TestFirstPermittedTarget(t *testing.T) {
	rule := func(kind, pattern string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Kind: kind, Pattern: pattern}
	}
	type rules = []db.AssetInterceptRule
	disabled := rule("exact_domain", "disabled.example")
	disabled.Enabled = false
	cases := []struct {
		name         string
		text         string
		block, allow rules
		want         string // host, "" for none
	}{
		{"denied name is skipped for the URL", "Target denied.example.com; see https://shop.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, "shop.example.org"},
		{"denied URL is skipped for the next one", "Test https://denied.example.com:8443/a and https://shop.example.org", rules{rule("domain_suffix", "denied.example.com")}, nil, "shop.example.org"},
		{"denied only", "Test https://denied.example.com", rules{rule("exact_domain", "denied.example.com")}, nil, ""},
		{"block wins over an exact allow rule", "Test the shop", rules{rule("exact_domain", "denied.example.com")}, rules{rule("exact_domain", "denied.example.com"), rule("exact_domain", "shop.example.org")}, "shop.example.org"},
		{"denied URL does not promote an incidental name", "Test the ASP.NET app at https://denied.example.com, not https://shop.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, ""},
		{"denied name does not promote an excluded URL", "Target denied.example.com; do not use https://shop.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, ""},
		{"named domain after its denied URL", "Target example.com; start at https://denied.example.com", rules{rule("exact_domain", "denied.example.com")}, nil, "example.com"},
		{"denied name does not promote a URL listed as excluded", "Target denied.example.com; exclude a.example.org and https://b.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, ""},
		{"negation inside a URL is not prose", "Test https://denied.example.com/not-found and https://shop.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, "shop.example.org"},
		{"negation inside a host name is not prose", "Test not.example.com and shop.example.org", rules{rule("exact_domain", "not.example.com")}, nil, "shop.example.org"},
		{"block rule on the stored root URL", "Test the app", rules{rule("exact_url", "https://app.example.com")}, rules{rule("exact_domain", "app.example.com")}, ""},
		{"denied name does not promote an excluded one", "Test denied.example.com but never shop.example.org", rules{rule("exact_domain", "denied.example.com")}, nil, ""},
		{"outside the allow rules", "Use https://dns.google; assess https://example.com", nil, rules{rule("domain_suffix", "example.com")}, "example.com"},
		{"text choice among exact allow rules", "Test https://b.example.com", nil, rules{rule("exact_domain", "a.example.com"), rule("exact_domain", "b.example.com")}, "b.example.com"},
		{"exact rule when the text names no permitted target", "See https://dns.google", nil, rules{disabled, rule("cidr", "10.0.0.0/24"), rule("exact_ip", "2001:DB8::7")}, "2001:db8::7"},
		{"exact URL rule", "Test the login", nil, rules{rule("exact_url", "http://app.local:8080/login")}, "app.local"},
	}
	for _, c := range cases {
		got, ok := firstPermittedTarget(targetCandidates(c.text, nil, false), c.block, c.allow)
		if got.host != c.want || ok != (c.want != "") {
			t.Errorf("%s: got %+v, %v; want host %q", c.name, got, ok, c.want)
		}
	}
}

// A new task never takes a denied domain as its root target.
func TestPermittedSeedTargetReadsTaskRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	task, err := m.CreateTaskWithOptions("", "Target denied.example.com; see https://shop.example.org", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "denied.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}
	if got, ok := s.permittedSeedTarget(task, task.Goal); !ok || got.host != "shop.example.org" {
		t.Fatalf("got %+v, %v; want shop.example.org", got, ok)
	}
	if got, ok := s.permittedSeedTarget(task, "Target denied.example.com"); ok {
		t.Fatalf("a denied domain was chosen: %+v", got)
	}
}
