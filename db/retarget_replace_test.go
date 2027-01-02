package db

import "testing"

func TestReplaceHostCaseInsensitiveMatchesWholeHostOnly(t *testing.T) {
	t.Parallel()
	cases := []struct{ text, old, new, want string }{
		{"http://10.0.0.1/ and http://10.0.0.10/", "10.0.0.1", "10.0.0.5", "http://10.0.0.5/ and http://10.0.0.10/"},
		{"notexample.com and Example.com:8080", "example.com", "new.com", "notexample.com and new.com:8080"},
		{"example.com.evil.net", "example.com", "new.com", "example.com.evil.net"},
		{"api.example.com, then example.com.", "example.com", "new.com", "api.new.com, then new.com."},
		{"1.10.0.0.1 and (10.0.0.1)", "10.0.0.1", "10.0.0.5", "1.10.0.0.1 and (10.0.0.5)"},
		{"http://[fe80::1]:80/ and fe80::1:5", "fe80::1", "fe80::2", "http://[fe80::2]:80/ and fe80::1:5"},
		{"2001:db8::1", "db8::1", "db8::2", "2001:db8::1"},
		{"see example.com", "example.com", "a$1b", "see a$1b"},
		{"test.test.test and a.test.test.test", "test.test", "new.com", "test.new.com and a.test.new.com"},
		{"target fe80::1: scan", "fe80::1", "fe80::2", "target fe80::2: scan"},
		{"node:fe80::1 and fe80::1:dead-end", "fe80::1", "fe80::2", "node:fe80::2 and fe80::2:dead-end"},
		{"2001:fe80::1 and fe80::1:5: scan", "fe80::1", "fe80::2", "2001:fe80::1 and fe80::1:5: scan"},
		{"id 12345:fe80::1", "fe80::1", "fe80::2", "id 12345:fe80::2"},
	}
	for _, c := range cases {
		got, _ := replaceHostCaseInsensitive(c.text, c.old, c.new)
		if got != c.want {
			t.Errorf("replace(%q, %q→%q) = %q, want %q", c.text, c.old, c.new, got, c.want)
		}
	}
	if _, ok := replaceHostCaseInsensitive("http://10.0.0.10/", "10.0.0.1", "10.0.0.5"); ok {
		t.Errorf("a longer host reported as replaced")
	}
}

func TestRetargetGoalSuffixMatchesWholeHostOnly(t *testing.T) {
	t.Parallel()
	cases := []struct{ goal, want string }{
		{"scan 10.0.0.9", "scan 10.0.0.1"},
		{"scan 10.0.0.10", "scan 10.0.0.10 [Target: http://10.0.0.1/]"},
		{"scan 10.0.0.1 too", "scan 10.0.0.1 too"},
		{"scan the app", "scan the app [Target: http://10.0.0.1/]"},
	}
	for _, c := range cases {
		if got := retargetGoal(c.goal, "10.0.0.9", "10.0.0.1", "", "", "http://10.0.0.1/"); got != c.want {
			t.Errorf("retargetGoal(%q) = %q, want %q", c.goal, got, c.want)
		}
	}
}

func TestRetargetGoalFollowsThePort(t *testing.T) {
	cases := []struct{ goal, oldHost, newHost, newPort, newURL, want string }{
		{"http://127.0.0.1:31001/login", "127.0.0.1", "127.0.0.1", "31002", "http://127.0.0.1:31002", "http://127.0.0.1:31002/login"},
		{"http://old.test:31001/ and old.test:31001.", "old.test", "new.test", "31002", "http://new.test:31002", "http://new.test:31002/ and new.test:31002."},
		{"http://old.test:8080/a", "old.test", "new.test", "", "http://new.test", "http://new.test/a"},
		{"http://[fe80::1]:80/", "fe80::1", "fe80::2", "81", "http://[fe80::2]:81", "http://[fe80::2]:81/"},
		{"http://old.test/a", "old.test", "new.test", "81", "http://new.test:81", "http://new.test/a [Target: http://new.test:81]"},
		{"old.test:80 and old.test:22", "old.test", "new.test", "81", "http://new.test:81", "new.test:80 and new.test:22 [Target: http://new.test:81]"},
		{"new.test:80 and new.test:22 [Target: http://new.test:81]", "new.test", "new.test", "81", "http://new.test:81", "new.test:80 and new.test:22 [Target: http://new.test:81]"},
		{"scan old.test:80,443", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:80,443 [Target: http://new.test:81]"},
		{"scan old.test:80-90", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:80-90 [Target: http://new.test:81]"},
		{"new.test:80 and new.test:22 [Target: http://new.test:81]", "new.test", "new.test", "82", "http://new.test:82", "new.test:80 and new.test:22 [Target: http://new.test:82]"},
		{"new.test:80 and new.test:22 [Target: http://new.test:81] [Target: http://new.test:82]", "new.test", "new.test", "81", "http://new.test:81", "new.test:80 and new.test:22 [Target: http://new.test:81]"},
		{"scan the app [Target: http://[fe80::1]:80/]", "fe80::1", "fe80::2", "81", "http://[fe80::2]:81/", "scan the app [Target: http://[fe80::2]:81/]"},
		{"scan old.test:80 [Target: http://other.test:9]", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:81 [Target: http://other.test:9]"},
		{"scan new.test:80,443 [Target: http://old.test/]", "old.test", "new.test", "", "http://new.test/", "scan new.test:80,443 [Target: http://new.test/]"},
		{"scan old.test:80, 443", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:80, 443 [Target: http://new.test:81]"},
		{"scan old.test.:80/a", "old.test", "new.test", "81", "http://new.test:81", "scan new.test.:81/a"},
		{"scan old.test:80, then report", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:81, then report"},
		{"scan old.test:80, 10.0.0.7:80, old.test:80", "old.test", "new.test", "81", "http://new.test:81", "scan new.test:81, 10.0.0.7:80, new.test:81"},
		{"scan old.test:31001 [Target: http://old.test:31001]", "old.test", "old.test", "5", "http://old.test:5", "scan old.test:5"},
	}
	for _, c := range cases {
		if got := retargetGoal(c.goal, c.oldHost, c.newHost, goalPort(c.goal, c.oldHost), c.newPort, c.newURL); got != c.want {
			t.Errorf("retarget %q to %s = %q, want %q", c.goal, c.newURL, got, c.want)
		}
	}
	// Only the port of the retired target moves.
	if got, _ := retargetText("not old.test:22, only old.test:80", "old.test", "new.test", "80", "81"); got != "not new.test:22, only new.test:81" {
		t.Errorf("constraint = %q", got)
	}
	// A number after the port continues a port list, an address does not.
	for _, c := range []struct{ rest, port string }{
		{",443", "80"},
		{", 443.", "80"},
		{",443,8080", "80"},
		{", 443-450)", "80"},
		{",443/tcp", "80"},
		{"-90", "80"},
		{" - 90", "80"},
		{", 443: both", "80"},
		{", 10.0.0.7:80", "81"},
		{",10.0.0.7", "81"},
		{", 10.0.0.0/8", "81"},
		{", 2001:db8::1", "81"},
		{", 3com.test:80", "81"},
		{", 10-20.test", "81"},
		{" - 10.0.0.7:80", "81"},
		{", http://10.0.0.7:80", "81"},
	} {
		if got, _ := retargetText("only old.test:80"+c.rest, "old.test", "new.test", "80", "81"); got != "only new.test:"+c.port+c.rest {
			t.Errorf("%q after the port: got %q", c.rest, got)
		}
	}
}
