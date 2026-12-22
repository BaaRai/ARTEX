package server

import "testing"

// The goal URL of an IPv6 literal carries brackets, and "]" otherwise ends a
// link, so only the brackets around the host belong to it.
func TestFirstGoalURL(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"ipv6 with port and path", "test http://[2001:db8::1]:8080/app now", "http://[2001:db8::1]:8080/app"},
		{"ipv6 without port", "test https://[2001:db8::1]", "https://[2001:db8::1]"},
		{"ipv6 without port with path", "test http://[::1]/a/b?q=1", "http://[::1]/a/b?q=1"},
		{"ipv4 mapped", "test http://[::FFFF:192.0.2.1]/", "http://[::FFFF:192.0.2.1]/"},
		{"trailing punctuation", "Target is http://[2001:db8::1].", "http://[2001:db8::1]"},
		{"trailing punctuation after port", "Targets: http://[::1]:80, and more", "http://[::1]:80"},
		{"ipv6 in markdown", "see [the app](http://[::1]:80/x) first", "http://[::1]:80/x"},
		{"ipv6 in parentheses", "the app (http://[::1]) is up", "http://[::1]"},
		{"ipv6 in brackets", "[http://[::1]:80/]", "http://[::1]:80/"},
		{"ipv6 as link text", "[http://[::1]](x)", "http://[::1]"},
		{"malformed ipv6 then a valid link", "http://[zz]/ or http://a.test/x", "http://a.test/x"},
		{"unclosed bracket then a valid link", "http://[::1 or http://a.test/x", "http://a.test/x"},
		{"hostname", "test http://app.example.com:8080/x.", "http://app.example.com:8080/x"},
		{"ipv4", "test https://192.0.2.1/login", "https://192.0.2.1/login"},
		{"userinfo", "test http://user:pw@a.test/x", "http://user:pw@a.test/x"},
		{"ipv6 with userinfo", "test http://user:pw@[::1]:8080/x", "http://user:pw@[::1]:8080/x"},
		{"at sign and brackets in a path", "http://a.test/@[1]", "http://a.test/@[1"},
		{"hostname in markdown", "[text](http://a.test/x)", "http://a.test/x"},
		{"hostname in brackets", "[http://a.test/x]", "http://a.test/x"},
		{"bracket ends a path", "http://a.test/x][1]", "http://a.test/x"},
		{"no link", "test http:// only", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstGoalURL(tc.text); got != tc.want {
				t.Fatalf("firstGoalURL(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}
