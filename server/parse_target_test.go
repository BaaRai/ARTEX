package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
		{"Do not test https://example.com/admin. Resolver https://resolver.example.net", "https", "example.com", 443},
		{"Do not scan https://example.com at night; resolver https://resolver.example.net", "https", "example.com", 443},
		{"Do not exclude https://example.com; resolver https://resolver.example.net", "https", "example.com", 443},
		{"Do not scan example.com at night; report to ops.example.org", "https", "example.com", 443},
		{"Target example.com:8443; do not touch https://example.com/admin", "https", "example.com", 8443},
		// A name served from the URL, or a product, is not the target.
		{"Target example.com staging environment at https://staging.example.org", "https", "staging.example.org", 443},
		{"Target the staging.example.com login, hosted at https://shop.example.org", "https", "shop.example.org", 443},
		{"Target ASP.NET application https://shop.example.com", "https", "shop.example.com", 443},
		// A name the text calls the target wins over a later reference URL.
		{"Target 10.0.0.1.dns.example:8080; docs at https://docs.example.org", "http", "10.0.0.1.dns.example", 8080},
		{"Full pentest of *.shop.example. Resolve names with DoH at https://resolver.example.net/resolve.", "https", "shop.example", 443},
		{"Target example.com; use https://search.example.net for OSINT", "https", "example.com", 443},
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
		"Test 10.0.0.1.dns.examplehttps://10.0.0.1.dns.example": "10.0.0.1.dns.example",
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
		for _, neg := range []string{"no", "nothing is", "not", "never", "don't", "shouldn’t", "cannot", "avoid", "skip", "without", "except", "不要", "请不要", "ไม่ต้อง", "กรุณาอย่า", "ไม่"} {
			check(neg+" "+cue+" https://example.com; resolver https://resolver.example.net", "example.com")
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
		{"outside the allow rules", "Use https://resolver.example.net; assess https://example.com", nil, rules{rule("domain_suffix", "example.com")}, "example.com"},
		{"text choice among exact allow rules", "Test https://b.example.com", nil, rules{rule("exact_domain", "a.example.com"), rule("exact_domain", "b.example.com")}, "b.example.com"},
		{"exact rule when the text names no permitted target", "See https://resolver.example.net", nil, rules{disabled, rule("cidr", "10.0.0.0/24"), rule("exact_ip", "2001:DB8::7")}, "2001:db8::7"},
		{"exact URL rule", "Test the login", nil, rules{rule("exact_url", "http://app.local:8080/login")}, "app.local"},
	}
	for _, c := range cases {
		got, ok := firstPermittedTarget(c.text, targetCandidates(c.text, nil, false), c.block, c.allow)
		if got.host != c.want || ok != (c.want != "") {
			t.Errorf("%s: got %+v, %v; want host %q", c.name, got, ok, c.want)
		}
	}
}

// What the text excludes is never the root target, also when an exact allow
// rule of the task names it. Without another target there is none.
func TestExcludedTargetIsNotSeededFromAllowRule(t *testing.T) {
	type rules = []db.AssetInterceptRule
	domain := func(p string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: p}
	}
	ip := func(p string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: p}
	}
	page := func(p string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Kind: "exact_url", Pattern: p}
	}
	cases := []struct {
		name, text string
		allow      rules
		want       string // root URL, "" for none
	}{
		{"domain", "Test the shop. Do not test docs.example.org.", rules{domain("docs.example.org")}, ""},
		{"domain, other rule", "Do not test docs.example.org.", rules{domain("docs.example.org"), domain("shop.example.com")}, "https://shop.example.com"},
		{"domain excluded behind its name", "docs.example.org is out of scope.", rules{domain("docs.example.org")}, ""},
		{"domain in another spelling", "Do not test Docs.Example.ORG", rules{domain("docs.example.org.")}, ""},
		{"internationalized domain", "Do not test bücher.example.", rules{domain("xn--bcher-kva.example")}, ""},
		{"domain in quotes", "Exclude `docs.example.org`, `www.example.org`.", rules{domain("docs.example.org"), domain("www.example.org")}, ""},
		{"subdomain of an excluded domain", "Do not test example.org.", rules{domain("docs.example.org")}, ""},
		{"parent of an excluded domain", "Do not test docs.example.org.", rules{domain("example.org")}, "https://example.org"},
		{"domain and a rule for its URL", "Do not test docs.example.org.", rules{page("https://docs.example.org/login")}, ""},
		{"single-label host", "Do not test juiceshop.", rules{page("http://juiceshop:3000/")}, ""},
		{"limit on an action", "Do not brute force juiceshop.", rules{page("http://juiceshop:3000/")}, "http://juiceshop:3000"},
		{"passed over in the text", "Target blocked.example.com; do not use the docs at https://docs.example.org", rules{domain("docs.example.org")}, ""},

		{"IPv4", "Do not test 10.0.0.5.", rules{ip("10.0.0.5")}, ""},
		{"IPv6 in another spelling", "Do not test 2001:DB8:0::7.", rules{ip("2001:db8::7")}, ""},
		{"IPv6 URL", "Do not test http://[2001:db8::7]:80/", rules{ip("2001:db8::7")}, ""},
		{"network", "Exclude 10.0.0.0/24.", rules{ip("10.0.0.5"), ip("10.0.1.5")}, "http://10.0.1.5"},
		{"IPv6 network", "Exclude 2001:db8::/32", rules{ip("2001:db8::7")}, ""},
		{"range", "Exclude 10.0.0.1-10.0.0.20 and 10.0.0.40-50.", rules{ip("10.0.0.5"), ip("10.0.0.45"), ip("10.0.0.30")}, "http://10.0.0.30"},

		{"URL", "Do not test https://docs.example.org", rules{page("https://docs.example.org")}, ""},
		{"URL and a rule for its domain", "Do not use https://docs.example.org/guide.", rules{domain("docs.example.org")}, ""},
		{"excluded page", "Do not test https://shop.example.com/admin.", rules{page("https://shop.example.com/admin")}, ""},
		{"page below an excluded one", "Do not test shop.example.com/admin", rules{page("https://shop.example.com/admin/users?id=1")}, ""},
		{"excluded page, another page", "Do not test https://shop.example.com/admin.", rules{page("https://shop.example.com/administration")}, "https://shop.example.com"},
		{"excluded page, its host", "Do not test https://shop.example.com/admin.", rules{domain("shop.example.com")}, "https://shop.example.com"},

		{"port", "Do not test shop.example.com:8443.", rules{page("https://shop.example.com:8443/login")}, ""},
		{"port, another port", "Do not test shop.example.com:8443.", rules{page("https://shop.example.com/login")}, "https://shop.example.com"},
		{"default port", "Do not test shop.example.com:443.", rules{domain("shop.example.com")}, ""},

		{"wildcard", "Do not test *.example.org.", rules{domain("docs.example.org")}, ""},
		{"wildcard and its own name", "Do not test *.example.org.", rules{domain("example.org")}, ""},
		{"wildcard behind its name", "*.example.org is out of scope", rules{domain("a.docs.example.org")}, ""},
		{"wildcard URL", "Exclude https://*.example.org", rules{domain("docs.example.org")}, ""},
		{"all other hosts", "Target blocked.example.com; all other *.example.org are out of scope", rules{domain("docs.example.org")}, ""},
		{"wildcard of another domain", "Do not test *.example.org.", rules{domain("notexample.org")}, "https://notexample.org"},
	}
	block := rules{domain("blocked.example.com")}
	for _, c := range cases {
		got, ok := firstPermittedTarget(c.text, targetCandidates(c.text, nil, false), block, c.allow)
		if ok != (c.want != "") || ok && got.rootURL() != c.want {
			t.Errorf("%s: %q gives %+v, %v; want %q", c.name, c.text, got, ok, c.want)
		}
	}
}

// Ports, networks, ranges and wildcards exclude the targets of the text too.
func TestExclusionKindsApplyToTextTargets(t *testing.T) {
	for text, want := range map[string]string{
		"Exclude 10.0.0.0/24; test shop.example.com":                           "https://shop.example.com",
		"Exclude 10.0.0.1-10.0.0.20; test shop.example.com":                    "https://shop.example.com",
		"Exclude 10.0.0.1 - 10.0.0.20; test shop.example.com":                  "https://shop.example.com",
		"Test 10.0.0.5. Do not test 10.0.0.0/24.":                              "",
		"Test https://shop.example.com. Do not test shop.example.com:443.":     "",
		"Test https://shop.example.com. Do not test shop.example.com:8443.":    "https://shop.example.com",
		"Exclude *.example.org; see https://docs.example.org":                  "",
		"Test https://a.example.com; all other *.example.com are out of scope": "https://a.example.com",
		"Test example.com. Do not test *.example.com.":                         "https://example.com",
		"Do not use `docs.example.org`; test shop.example.com":                 "https://shop.example.com",
		"Scan 10.0.0.1-10.0.0.20":                                              "http://10.0.0.1",
	} {
		got := ""
		if c := targetCandidates(text, nil, false); len(c) > 0 {
			got = c[0].rootURL()
		}
		if got != want {
			t.Errorf("targetCandidates(%q) = %q, want %q", text, got, want)
		}
	}
}

// A page the text excludes is not fetched at start, whatever names it.
func TestExcludedPageIsNotFetched(t *testing.T) {
	rule := func(p string) []db.AssetInterceptRule {
		return []db.AssetInterceptRule{{Enabled: true, Kind: "exact_url", Pattern: p}}
	}
	for _, c := range []struct {
		text  string
		allow []db.AssetInterceptRule
		want  string
	}{
		{"Test https://shop.example.com/admin/users. Do not test https://shop.example.com/admin.", nil, ""},
		{"Do not scan https://shop.example.com/ at night", rule("https://shop.example.com/"), ""},
		{"Test https://shop.example.com/a, do not test https://shop.example.com/b", nil, "https://shop.example.com/a"},
		{"Test https://shop.example.com/a", rule("https://shop.example.com/a"), "https://shop.example.com/a"},
	} {
		got, ok := firstPermittedTarget(c.text, targetCandidates(c.text, nil, false), nil, c.allow)
		if !ok || got.host != "shop.example.com" || got.url != c.want {
			t.Errorf("%q: got %+v, %v; want URL %q", c.text, got, ok, c.want)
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

	// An exclusion at the end of the description, without a full stop, holds for
	// the allow rule that names the same host.
	excluded, err := m.CreateTaskWithOptions("Do not test docs.example.org", "Audit the shop", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "docs.example.org"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(excluded.ID, DeleteTaskOptions{}) })
	if got, ok := s.permittedSeedTarget(excluded, taskText(excluded.Description, excluded.Goal)); ok {
		t.Fatalf("an excluded domain was chosen from the allow rule: %+v", got)
	}
	if got, ok := s.permittedSeedTarget(excluded, "Audit the shop"); !ok || got.host != "docs.example.org" {
		t.Fatalf("got %+v, %v; want docs.example.org from the allow rule", got, ok)
	}
}

// The end of the description and the start of the goal are not one sentence.
func TestTaskTextKeepsDescriptionAndGoalApart(t *testing.T) {
	for _, c := range []struct{ description, goal, want string }{
		{"Do not test docs.example.org", "Audit https://shop.example.com", "shop.example.com"},
		{"Do not test docs.example.org", "shop.example.com is the target", "shop.example.com"},
		{"Do not test docs.example.org", "Audit the shop", ""},
		{"Out of scope:\ndocs.example.org\nmail.example.org", "shop.example.com", "shop.example.com"},
	} {
		if _, host, _, _ := parseTarget(taskText(c.description, c.goal)); host != c.want {
			t.Errorf("%q + %q: got %q, want %q", c.description, c.goal, host, c.want)
		}
	}
}

// A narrower exclusion takes neither the root nor the operator scope from a
// wide target.
func TestNarrowExclusionKeepsWideTarget(t *testing.T) {
	for _, c := range []struct{ goal, root, scope string }{
		// A wildcard goal never got an operator scope: it names no exact host.
		{"Target *.example.com, do not test admin.example.com", "https://example.com", ""},
		{"Target example.com, do not test admin.example.com", "https://example.com", "example.com"},
		{"Target example.com, out of scope: https://example.com/admin", "https://example.com", "example.com"},
		{"Target https://example.com, out of scope: https://example.com/admin", "https://example.com", "example.com"},
		{"Target example.com, do not test example.com:8443", "https://example.com", "example.com"},
		{"Target 10.0.0.5, do not test 10.0.0.6", "http://10.0.0.5", "10.0.0.5"},
	} {
		got := ""
		if t := targetCandidates(c.goal, nil, false); len(t) > 0 {
			got = t[0].rootURL()
		}
		if _, scope, _, _ := parseInitialGoalTarget(c.goal, nil, false); got != c.root || scope != c.scope {
			t.Errorf("%q: root %q, scope %q; want %q, %q", c.goal, got, scope, c.root, c.scope)
		}
	}
}

// Only a word that means "not" turns an exclusion round. Any other Thai or
// Chinese text in front of it, also one that ends in such a syllable, does not.
func TestExclusionAfterThaiOrChineseText(t *testing.T) {
	allow := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "docs.example.org"}}
	for _, before := range []string{"กรุณา ", "กรุณา", "请 ", "请", "中 ", "分别 ", "特别", "差别 ", "非常 ", "不同 ", "หรือไม่ ", "ไม่นาน ", "อย่างไรก็ตาม ", "ไม่\n", "不\n"} {
		for _, exclusion := range []string{
			"exclude https://docs.example.org", "exclude docs.example.org", "out of scope: docs.example.org", "do not test https://docs.example.org",
			"exclude โดเมน docs.example.org", "exclude docs.example.org ออก", "docs.example.org is out of scope",
			"docs.example.org ถือว่า out of scope", "docs.example.org ให้ exclude ออก", "docs.example.org: exclude",
		} {
			for _, target := range []string{"; target https://shop.example.com", "\nTarget: shop.example.com", ""} {
				text := before + exclusion + target
				want := ""
				if target != "" {
					want = "shop.example.com"
				}
				candidates := targetCandidates(text, nil, false)
				got := ""
				if len(candidates) > 0 {
					got = candidates[0].host
				}
				if got != want {
					t.Errorf("%q gives %q, want %q", text, got, want)
				}
				if got, ok := firstPermittedTarget(text, candidates, nil, allow); ok {
					t.Errorf("%q with an allow rule for the excluded host gives %q", text, got.host)
				}
				if _, scope, _, ok := parseInitialGoalTarget(text, nil, false); ok && scope != want {
					t.Errorf("%q grants %q", text, scope)
				}
			}
		}
	}
	// It is not clear what is excluded: the host is not approved.
	for _, text := range []string{"exclude ผู้ให้บริการ docs.example.org", "docs.example.org - exclude\n- wiki.example.org"} {
		if c := targetCandidates(text, nil, false); len(c) > 0 {
			t.Errorf("%q gives %+v, want no target", text, c)
		}
		if _, scope, _, ok := parseInitialGoalTarget(text, nil, false); ok {
			t.Errorf("%q grants %q", text, scope)
		}
	}
}

// An English exclusion in Thai or Chinese text excludes the host that it is tied
// to. One about a part of the target, about the hosts below or about nothing leaves
// the target alone.
func TestMixedTextExcludesOnlyItsHost(t *testing.T) {
	for behind, other := range map[string]string{
		" โดเมนที่ out of scope\n- docs.example.org":                       "",
		" : ระบบที่ out of scope\ndocs.example.org":                        "",
		" รายการที่ให้ exclude\n- https://docs.example.org":                "",
		" ระบบชำระเงิน out of scope":                                       "",
		" (ระบบชำระเงินถือว่า out of scope)":                               "",
		" (ดู out of scope ด้านล่าง)\n\nOut of scope:\n- docs.example.org": "",
		" ไม่ถูก exclude":                                                  "",
		" ไม่มีอะไร out of scope":                                          "",
		" 没有任何 out of scope":                                               "",
		" (ถูก exclude จาก WAF แล้ว)":                                      "",
		" ให้ exclude docs.example.org":                                    "",
		" ให้ exclude เป้าหมาย docs.example.org":                           "",
		" ให้ out of scope: docs.example.org":                              "",
		" (out of scope มีดังนี้ docs.example.org)":                        "",
		" ระบบชำระเงิน out of scope\n- wiki.example.org":                   "wiki.example.org",
	} {
		for _, before := range []string{"เป้าหมาย: ", "ทดสอบ https://", "Target: ", "Scope:\n- https://", "目标: "} {
			for _, end := range []string{"\n", "\r\n"} {
				text := strings.ReplaceAll(before+"shop.example.com"+behind, "\n", end)
				candidates := targetCandidates(text, nil, false)
				if len(candidates) == 0 || candidates[0].host != "shop.example.com" && candidates[0].host != other {
					t.Errorf("%q gives %+v, want shop.example.com", text, candidates)
				}
				if _, scope, _, _ := parseInitialGoalTarget(text, nil, false); scope != "shop.example.com" {
					t.Errorf("%q grants %q, want shop.example.com", text, scope)
				}
			}
		}
	}
	for text, want := range map[string]string{
		"เป้าหมาย: docs.example.org ถูก exclude ให้ทดสอบ https://shop.example.com แทน": "shop.example.com",
		"docs.example.org ถือว่า out of scope ทดสอบ https://shop.example.com":          "shop.example.com",
		"Scope:\n- docs.example.org ถือว่า out of scope\n- shop.example.com":           "shop.example.com",
		"docs.example.org และ wiki.example.org ถือว่า out of scope":                    "",
		"เป้าหมาย: shop.example.com และ docs.example.org/guide ให้ exclude":            "",
		// Which of the two is excluded?
		"Target: docs.example.org - exclude\n- wiki.example.org":  "",
		"Target: docs.example.org: exclude\r\nwiki.example.org":   "",
		"Out of scope:\n- bücher.example\n- docs.example.org":     "",
		"Out of scope:\n- ธนาคาร.example.net\n- docs.example.org": "",
		"Test ➡️shop.example.com":                                 "shop.example.com",
		"ข้อ ก.shop.example.com":                                  "shop.example.com",
	} {
		got := ""
		if candidates := targetCandidates(text, nil, false); len(candidates) > 0 {
			got = candidates[0].host
		}
		if got != want {
			t.Errorf("%q gives %q, want %q", text, got, want)
		}
		if _, scope, _, ok := parseInitialGoalTarget(text, nil, false); ok && scope != want {
			t.Errorf("%q grants %q", text, scope)
		}
	}
}

// What the text says about names and pages that are not written like an ASCII URL.
func TestExclusionOfListsPagesAndIDN(t *testing.T) {
	for _, c := range []struct{ text, host, url, scope string }{
		{"Do not use https://docs.example.org/guide and https://wiki.example.org/home; target shop.example.com", "shop.example.com", "", ""},
		{"Do not use https://docs.example.org/a, https://wiki.example.org/b and https://faq.example.org/c; test https://shop.example.com", "shop.example.com", "https://shop.example.com", ""},
		{"Do not use:\n- https://docs.example.org/a\n- https://wiki.example.org/b\n\nTarget: shop.example.com", "shop.example.com", "", ""},
		{"Do not test https://shop.example.com/a and https://shop.example.com/b; test https://shop.example.com/c", "shop.example.com", "", ""},
		{"Do not use https://docs.example.org/a. Do not test https://shop.example.com/b", "shop.example.com", "", ""},

		{"shop.example.com/admin is out of scope.", "shop.example.com", "", ""},
		{"Test https://shop.example.com/admin; shop.example.com/admin is out of scope", "shop.example.com", "", ""},
		{"Test https://shop.example.com/; shop.example.com/admin is out of scope", "shop.example.com", "https://shop.example.com/", "shop.example.com"},
		{"https://shop.example.com and docs.example.org/guide is out of scope", "", "", ""},
		{"docs.example.org/guide, wiki.example.org are out of scope but test shop.example.com", "shop.example.com", "", ""},
		{"docs.example.org/ is out of scope. Target: shop.example.com", "shop.example.com", "", ""},

		{"Exclude https://docs.example.org/guide; target https://shop.example.com", "shop.example.com", "https://shop.example.com", ""},
		{"Exclude https://docs.example.org/guide\nTarget: shop.example.com", "shop.example.com", "", ""},
		{"Exclude https://docs.example.org/?q=1; test shop.example.com", "shop.example.com", "", ""},
		{"Target https://shop.example.com/Admin; do not test https://shop.example.com/admin", "shop.example.com", "https://shop.example.com/Admin", "shop.example.com"},
		{"Target https://shop.example.com/admin/x; do not test https://shop.example.com/admin", "shop.example.com", "", ""},
		{"Target https://shop.example.com/admin-x; do not test https://shop.example.com/admin", "shop.example.com", "https://shop.example.com/admin-x", "shop.example.com"},

		{"Do not test bücher.example", "", "", ""},
		{"Do not test bücher.example; test https://xn--bcher-kva.example", "", "", ""},
		{"Do not test *.bücher.example; test https://www.xn--bcher-kva.example", "", "", ""},
		{"Do not test bu\u0308cher.example; test https://xn--bcher-kva.example", "", "", ""},
		{"https://xn--bcher-kva.example\nbücher.example is out of scope", "", "", ""},
		{"Do not test bücher.example. Target: shop.example.com", "shop.example.com", "", "shop.example.com"},
		{"Test bücher.example with the resolver at resolver.example.net", "resolver.example.net", "", ""},
		{"Test www.buücher.example", "", "", ""},
		{"ทดสอบshop.example.comด้วย", "shop.example.com", "", "shop.example.com"},
		{"请测试shop.example.com的登录", "shop.example.com", "", "shop.example.com"},
	} {
		var got seedTarget
		if candidates := targetCandidates(c.text, nil, false); len(candidates) > 0 {
			got = candidates[0]
		}
		if got.host != c.host || got.url != c.url {
			t.Errorf("%q gives %q %q, want %q %q", c.text, got.host, got.url, c.host, c.url)
		}
		if _, scope, _, _ := parseInitialGoalTarget(c.text, nil, false); scope != c.scope {
			t.Errorf("%q grants %q, want %q", c.text, scope, c.scope)
		}
	}
}

// The work grows with the length of the text, not with its square.
func TestLongTargetTextIsLinear(t *testing.T) {
	for name, part := range map[string]string{
		"pages":   "Do not test https://a.example.org/adminN; Test https://a.example.org/safeN; ",
		"paths":   "a.example.org/bN.example.org/",
		"files":   "notesN.sh https://a.example.org/N ",
		"queries": "Do not test https://a.example.org/p?q=N; Test https://a.example.org/p?p=N; ",
	} {
		var b strings.Builder
		for i := range 200_000 / len(part) {
			b.WriteString(strings.ReplaceAll(part, "N", strconv.Itoa(i)))
		}
		text := b.String()
		start := time.Now()
		targetCandidates(text, nil, false)
		parseInitialGoalTarget(text, nil, false)
		took := time.Since(start)
		t.Logf("%s: %d bytes in %v", name, len(text), took)
		if took > 10*time.Second {
			t.Errorf("%s: %d bytes took %v", name, len(text), took)
		}
	}
}

// A reason after a colon belongs to the exclusion. An allow rule for the excluded
// host does not make it the root.
func TestExclusionWithReason(t *testing.T) {
	allow := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "docs.example.org"}}
	for _, mark := range []string{
		" (out of scope: third party)", " - out of scope: managed by a vendor", " – out-of-scope: vendor", " (excluded: production)",
		" excluded: production", " (out of scope:vendor)", " is out of scope: third party",
	} {
		for _, text := range []string{
			"Scope:\n- docs.example.org%s\n- shop.example.com",
			"Scope:\n- shop.example.com\n- docs.example.org%s",
			"Scope:\r\n- docs.example.org%s\r\n- shop.example.com",
			"Scope:\n- https://docs.example.org/%s\n- https://shop.example.com",
			"Target: shop.example.com\ndocs.example.org%s",
			"docs.example.org%s\nTest shop.example.com",
		} {
			text = fmt.Sprintf(text, mark)
			candidates := targetCandidates(text, nil, false)
			if len(candidates) == 0 || candidates[0].host != "shop.example.com" {
				t.Errorf("%q gives %+v, want shop.example.com", text, candidates)
			}
			if got, ok := firstPermittedTarget(text, candidates, nil, allow); ok {
				t.Errorf("%q with an allow rule for the excluded host gives %q", text, got.host)
			}
			if _, scope, _, ok := parseInitialGoalTarget(text, nil, false); ok && scope != "shop.example.com" {
				t.Errorf("%q grants %q", text, scope)
			}
		}
	}
	// What is out of scope there is not the host in front of it.
	for _, text := range []string{
		"Target: shop.example.com (out of scope: denial of service)",
		"Test shop.example.com - out of scope: social engineering\nReport in English",
		"shop.example.com (out of scope: docs.example.org)",
		"shop.example.com - out of scope: docs.example.org, mail.example.org",
		"shop.example.com - out of scope:\n- docs.example.org",
		"shop.example.com\nOut of scope: third parties",
	} {
		c := targetCandidates(text, nil, false)
		if len(c) == 0 || slices.ContainsFunc(c, func(c seedTarget) bool { return c.host != "shop.example.com" }) {
			t.Errorf("%q gives %+v, want only shop.example.com", text, c)
		}
	}
}

// An exclusion belongs to its own line or list: the target next to it stays the
// target, and no excluded host becomes one. An allow rule for the target does
// not change that.
func TestExclusionListsEndWhereTheyEnd(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"qa1", "Test https://shop.example.com\ndocs.example.org and mail.example.org are out of scope\nwiki.example.net and files.example.net are out of scope", "shop.example.com"},
		{"qa2", "Test https://shop.example.com\ndocs.example.org and mail.example.org are out of scope", "shop.example.com"},
		{"qa1 bare", "Test shop.example.com\ndocs.example.org and mail.example.org are out of scope\nwiki.example.net and files.example.net are out of scope", "shop.example.com"},
		{"one line, dot", "Test shop.example.com. docs.example.org and mail.example.org are out of scope.", "shop.example.com"},
		{"one line, semicolon", "Test shop.example.com; docs.example.org, mail.example.org are out of scope", "shop.example.com"},
		{"one line, comma", "Test shop.example.com, docs.example.org is out of scope", "shop.example.com"},
		{"list first", "docs.example.org and mail.example.org are out of scope\nTest shop.example.com", "shop.example.com"},
		{"list first, two", "docs.example.org and mail.example.org are out of scope\nwiki.example.net and files.example.net are out of scope\nTest shop.example.com", "shop.example.com"},
		{"list first, label", "docs.example.org, mail.example.org are out of scope\nTarget: shop.example.com", "shop.example.com"},
		{"word before, commas", "Out of scope: docs.example.org, mail.example.org\nTarget: shop.example.com", "shop.example.com"},
		{"word before, after target", "Target: shop.example.com\nOut of scope: docs.example.org, mail.example.org", "shop.example.com"},
		{"word before, bullets", "Target: shop.example.com\n\nOut of scope:\n- docs.example.org\n- mail.example.org", "shop.example.com"},
		{"word before, bullets first", "Out of scope:\n- docs.example.org\n- mail.example.org\n\nTarget: shop.example.com", "shop.example.com"},
		{"word before, plain lines", "Out of scope:\ndocs.example.org\nmail.example.org\n\nTarget: shop.example.com", "shop.example.com"},
		{"word before, plain lines, target first", "Target: shop.example.com\n\nOut of scope:\ndocs.example.org\nmail.example.org", "shop.example.com"},
		{"bullets, each after", "- shop.example.com\n- docs.example.org is out of scope\n- mail.example.org is out of scope", "shop.example.com"},
		{"bullets, target then one", "Targets:\n- shop.example.com\n- docs.example.org is out of scope", "shop.example.com"},
		{"bullets, url target", "Test:\n- https://shop.example.com\n- docs.example.org is out of scope", "shop.example.com"},
		{"bullets, parenthesis", "- shop.example.com\n- docs.example.org (out of scope)", "shop.example.com"},
		{"in scope and out", "In scope: shop.example.com\nOut of scope: docs.example.org", "shop.example.com"},
		{"in scope sentence", "shop.example.com is in scope, docs.example.org is out of scope", "shop.example.com"},
		{"in scope and", "shop.example.com is in scope and docs.example.org is out of scope", "shop.example.com"},
		{"numbered", "1. shop.example.com\n2. docs.example.org is out of scope", "shop.example.com"},
		{"do not list", "Test shop.example.com\nDo not test docs.example.org, mail.example.org and wiki.example.net", "shop.example.com"},
		{"do not two lines", "Do not test docs.example.org and mail.example.org\nDo not test wiki.example.net\nTest shop.example.com", "shop.example.com"},
		{"comma newline list", "Exclude docs.example.org,\nmail.example.org,\nwiki.example.net\nTest shop.example.com", "shop.example.com"},
		{"crlf", "Test shop.example.com\r\ndocs.example.org and mail.example.org are out of scope\r\nwiki.example.net is out of scope", "shop.example.com"},
		{"url list", "Test https://shop.example.com\nhttps://docs.example.org and https://mail.example.org are out of scope\nhttps://wiki.example.net is out of scope", "shop.example.com"},
		{"table row", "Target shop.example.com\ndocs.example.org is excluded\nmail.example.org is excluded", "shop.example.com"},
		{"only excluded", "docs.example.org and mail.example.org are out of scope", ""},
		{"en plain", "Test shop.example.com and report", "shop.example.com"},
		{"narrow", "Target example.com\nadmin.example.com is out of scope", "example.com"},
		{"two targets", "Test shop.example.com and api.example.com\ndocs.example.org is out of scope", "shop.example.com"},
		{"heading without colon", "Test shop.example.com\nOut of scope\n- docs.example.org\n- mail.example.org", "shop.example.com"},
		{"heading 'Excluded'", "Target: https://shop.example.com\n\nExcluded\ndocs.example.org\nmail.example.org", "shop.example.com"},
		{"plain lines, verb", "Out of scope:\ndocs.example.org\nmail.example.org\n\nTest shop.example.com", "shop.example.com"},
		{"bullets, verb", "Out of scope:\n- docs.example.org\n- mail.example.org\n\nTest shop.example.com", "shop.example.com"},
		{"numbered heading", "Out of scope:\n1. docs.example.org\n2. mail.example.org\n\nTest shop.example.com", "shop.example.com"},
		{"commas then are", "Test shop.example.com, docs.example.org and mail.example.org are out of scope", "shop.example.com"},
		{"commas are, first", "docs.example.org, mail.example.org and wiki.example.net are out of scope. Test shop.example.com.", "shop.example.com"},
		{"and is, first", "docs.example.org and mail.example.org is out of scope\nTest shop.example.com", "shop.example.com"},
		{"without verb", "docs.example.org, mail.example.org out of scope\nTest shop.example.com", "shop.example.com"},
		{"list, then are on its own line", "- docs.example.org\n- mail.example.org\nare out of scope. Test shop.example.com", "shop.example.com"},
		{"bullet excluded first", "- docs.example.org is out of scope\n- shop.example.com", "shop.example.com"},
		{"target, no verb, comma", "shop.example.com, docs.example.org is out of scope", "shop.example.com"},
		{"target, no verb, dash", "shop.example.com, docs.example.org - out of scope", "shop.example.com"},
		{"three bullets", "- shop.example.com\n- docs.example.org is out of scope\n- api.example.com", "shop.example.com"},
		{"sentence end", "Do not test docs.example.org. shop.example.com is the target", "shop.example.com"},
		{"url path list", "Test https://shop.example.com/a\n- https://docs.example.org/b is out of scope", "shop.example.com"},
		{"bullet after an inline list", "Do not test docs.example.org, mail.example.org or wiki.example.net\n- shop.example.com", "shop.example.com"},
		{"are on its own line, target above", "Scope: shop.example.com\n- docs.example.org\n- mail.example.org\nare out of scope", "shop.example.com"},
		{"blank line ends plain list", "Exclude:\ndocs.example.org\n\nshop.example.com", "shop.example.com"},
	} {
		candidates := targetCandidates(c.text, nil, false)
		got := ""
		if len(candidates) > 0 {
			got = candidates[0].host
		}
		if got != c.want {
			t.Errorf("%s: %q gives %q, want %q", c.name, c.text, got, c.want)
		}
		if _, scope, _, ok := parseInitialGoalTarget(c.text, nil, false); ok && scope != c.want {
			t.Errorf("%s: %q grants %q, want %q or nothing", c.name, c.text, scope, c.want)
		}
		if c.want == "" {
			continue
		}
		allow := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: c.want}}
		if got, _ := firstPermittedTarget(c.text, candidates, nil, allow); got.host != c.want {
			t.Errorf("%s: %q with an allow rule gives %q, want %q", c.name, c.text, got.host, c.want)
		}
	}
}

// A list below a line that excludes is never the target, nor is a name that its
// own line excludes put ahead of the URL.
func TestListBelowExclusionIsNoTarget(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"Test https://shop.example.com ถือว่า out of scope\n- docs.example.org", ""},
		{"Target: shop.example.com - out of scope\n- docs.example.org", ""},
		{"Target: shop.example.com is out of scope\n\n1. docs.example.org\n2. mail.example.org", ""},
		{"https://shop.example.com = out of scope\n- docs.example.org\nReport in Thai", ""},
		{"Website: shop.example.com เป็น out of scope\ndocs.example.org", ""},
		{"## Exclusions\n- https://docs.example.org (third party)\n\n## Scope\n- https://shop.example.com", "shop.example.com"},
		{"Not in scope:\nhttps://docs.example.org (third party)\nhttps://mail.example.org\n\nTest https://shop.example.com", "shop.example.com"},
		{"Target: docs.example.org must not be tested\n\nTest https://shop.example.com", "shop.example.com"},
		{"Target: docs.example.org ไม่อยู่ใน scope\n\nทดสอบ https://shop.example.com", "shop.example.com"},
		// These keep their target.
		{"Scope:\n- docs.example.org is out of scope\n- shop.example.com", "shop.example.com"},
		{"docs.example.org is out of scope\n- shop.example.com", "shop.example.com"},
		{"Nothing is out of scope:\n- https://shop.example.com", "shop.example.com"},
		{"Out of scope: docs.example.org\n- https://shop.example.com", "shop.example.com"},
	} {
		for _, text := range []string{c.text, strings.ReplaceAll(c.text, "\n", "\r\n")} {
			candidates := targetCandidates(text, nil, false)
			got := ""
			if len(candidates) > 0 {
				got = candidates[0].host
			}
			if got != c.want {
				t.Errorf("%q gives %q, want %q", text, got, c.want)
			}
			allow := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "docs.example.org"}}
			if !strings.Contains(text, "docs.example.org") || strings.HasPrefix(text, "Target: docs") {
				continue
			}
			if got, _ := firstPermittedTarget(text, candidates, nil, allow); got.host == "docs.example.org" {
				t.Errorf("%q with an allow rule for docs.example.org gives that host", text)
			}
		}
	}
}
