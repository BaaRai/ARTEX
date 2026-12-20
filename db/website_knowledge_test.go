package db

import "testing"

func TestClassifyPage(t *testing.T) {
	cases := []struct {
		url, ct              string
		status               int
		hasSecret, hasForm   bool
		want                 string
	}{
		{"https://x/login", "text/html", 200, true, true, PageLogin},
		{"https://x/api/users", "application/json", 200, false, false, PageAPI},
		{"https://x/v1/orders", "text/html", 200, false, false, PageAPI},
		{"https://x/admin/panel", "text/html", 200, false, false, PageAdmin},
		{"https://x/contact", "text/html", 200, false, true, PageForm},
		{"https://x/about", "text/html", 200, false, false, PageContent},
		{"https://x/app.js", "application/javascript", 200, false, false, PageStatic},
		{"https://x/secret", "text/html", 401, false, false, PageAuthReq},
		{"https://x/missing", "text/html", 404, false, false, PageError},
		{"https://x/weird", "", 200, false, false, PageUnknown},
		// A query value must not drive route classification: a contact page with
		// ?next=/api/users is a form page, not an API endpoint, and ?name=admin
		// does not make a page an admin route.
		{"https://x/contact?next=/api/users", "text/html", 200, false, true, PageForm},
		{"https://x/search?name=admin", "text/html", 200, false, true, PageForm},
		// A genuine /api/ path is still classified from the path.
		{"https://x/api/users?q=admin", "text/html", 200, false, false, PageAPI},
	}
	for _, c := range cases {
		if got := ClassifyPage(c.url, c.status, c.ct, c.hasSecret, c.hasForm); got != c.want {
			t.Errorf("ClassifyPage(%q, %d, %q)=%q want %q", c.url, c.status, c.ct, got, c.want)
		}
	}
}

func TestAssessSecurityHeaders(t *testing.T) {
	got := AssessSecurityHeaders(map[string]string{
		"Content-Security-Policy":   "default-src 'self'",
		"X-Content-Type-Options":    "nosniff",
		"strict-transport-security": "max-age=31536000",
	})
	if got["content-security-policy"] != "present" {
		t.Error("CSP should be present (case-insensitive)")
	}
	if got["strict-transport-security"] != "present" {
		t.Error("HSTS should be present")
	}
	if got["x-frame-options"] != "missing" {
		t.Error("X-Frame-Options should be missing")
	}
	if got["permissions-policy"] != "missing" {
		t.Error("Permissions-Policy should be missing")
	}
	if len(got) != len(SecurityHeaders) {
		t.Errorf("expected %d assessed headers, got %d", len(SecurityHeaders), len(got))
	}
}
