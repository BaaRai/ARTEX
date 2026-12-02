package agent

import "testing"

func TestBuildSlug(t *testing.T) {
	cases := map[string]string{
		"Acme recon notes": "acme-recon-notes",
		"  SQLi & XSS  ":   "sqli-xss",
		"UPPER_case":       "upper-case",
		"...dots...":       "dots",
		"a/b/c":            "a-b-c",
		"":                 "",
		"héllo wörld":      "h-llo-w-rld",
	}
	for in, want := range cases {
		if got := buildSlug(in); got != want {
			t.Errorf("buildSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildIDRegex(t *testing.T) {
	ok := []string{"cust4-recon", "cust12-a", "c0"}
	bad := []string{"Cust4-x", "4cust", "cust4_x", "cust4 x", "cust4/x", ""}
	for _, s := range ok {
		if !buildValIDRe.MatchString(s) {
			t.Errorf("id %q should be valid", s)
		}
	}
	for _, s := range bad {
		if buildValIDRe.MatchString(s) {
			t.Errorf("id %q should be invalid", s)
		}
	}
}

func TestBuildRelPathRegex(t *testing.T) {
	ok := []string{"page.md", "access-control/idor.md", "a/b/c.md", "x_y.md"}
	bad := []string{"page.txt", "/abs.md", "UP.md", "page.MD", ".md", "nodotmd"}
	for _, s := range ok {
		if !buildRelOKRe.MatchString(s) {
			t.Errorf("path %q should be valid", s)
		}
	}
	for _, s := range bad {
		if buildRelOKRe.MatchString(s) {
			t.Errorf("path %q should be invalid", s)
		}
	}
	// ".." is rejected by the handler's explicit Contains check, not the regex.
}
