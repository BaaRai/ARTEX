package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The goal URL of an IPv6 literal carries brackets, and "]" otherwise ends a
// link, so only the brackets around the host belong to it.
func TestFirstGoalURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, text, want string }{
		{"ipv6 with port and path", "test http://[2001:db8::1]:8080/app now", "http://[2001:db8::1]:8080/app"},
		{"ipv6 without port", "test https://[2001:db8::1]", "https://[2001:db8::1]"},
		{"ipv6 without port with path", "test http://[::1]/a/b?q=1", "http://[::1]/a/b?q=1"},
		{"ipv6 with zone", "test http://[fe80::1%25eth0]/app now", "http://[fe80::1%25eth0]/app"},
		{"parenthesis in userinfo", "test http://u(name:pw@[::1]/a", "http://u(name:pw@[::1]/a"},
		{"zoned url after a plain one", "test http://[fe80::1%25eth0]/a or http://a.test/x", "http://a.test/x"},
		{"escapes stay as written", "test HTTP://u:p%77@a.test/x", "HTTP://u:p%77@a.test/x"},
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

// The error of a URL block rule repeats the goal URL, so both are redacted.
func TestFingerprintErrorLogDropsCredentials(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	for in, want := range map[string]string{
		"http://user:pw@a.test/x":     "http://a.test/x",
		"HTTPS://pw@[::1]:8080/x?q=1": "HTTPS://[::1]:8080/x?q=1",
		"http://user:p@pw@a.test":     "http://a.test",
		"http://a.test/@x":            "http://a.test/@x",
	} {
		buf.Reset()
		logFingerprintError("7", in, fmt.Errorf("gated: the URL %s matches the rule %q", in, in))
		if got := buf.String(); strings.Contains(got, "pw") || strings.Count(got, want) != 3 {
			t.Errorf("log for %q = %q, want %q three times", in, got, want)
		}
	}
}

// A secret in the query of the goal URL stays out of the log line, in the URL
// and in the error that repeats it.
func TestFingerprintErrorLogDropsQuerySecrets(t *testing.T) {
	const secret = "s3cr3tValue0123456789"
	for _, in := range []string{
		"https://app.example.com/cb?access_token=" + secret,
		"https://user:pw@app.example.com/cb?page=2&api_key=" + secret + "&lang=en",
		"https://app.example.com/cb?password=" + secret + "#top",
	} {
		sink, _ := captureLogSink(t)
		logFingerprintError("7", in, &url.Error{Op: "Get", URL: in, Err: fmt.Errorf("gated: the URL %s matches the rule %q", in, in)})
		got := sinkText(sink)
		if strings.Contains(got, secret) || strings.Contains(got, "user:pw") || strings.Count(got, "[REDACTED]") != 4 {
			t.Errorf("log for %q = %q, want the secret redacted four times", in, got)
		}
		if strings.Count(got, "https://app.example.com/cb?") != 4 || !strings.Contains(got, "task 7 ") {
			t.Errorf("log for %q = %q, want the task and the rest of the URL", in, got)
		}
	}
}

// The request carries the secret of the goal URL; the stored fact and the
// activity do not.
func TestFingerprintRecordDropsQuerySecrets(t *testing.T) {
	g := newGateServer(t)
	const secret = "s3cr3tValue0123456789"
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") == secret {
			sent.Add(1)
		}
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/home?"+r.URL.RawQuery, http.StatusFound)
		case "/home":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"self": "http://%s%s"}`, r.Host, r.URL.RequestURI())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	goal := srv.URL + "/start?page=2&access_token=" + secret
	task := g.newTask(t, db.TaskCreateOptions{})
	task.Goal = "Capture the flag on the console at " + goal

	fp, factID, err := g.s.FingerprintTarget(t.Context(), task, goal)
	if err != nil || fp == nil || factID == 0 {
		t.Fatalf("fp=%+v fact=%d err=%v", fp, factID, err)
	}
	if sent.Load() != 2 || len(fp.Warnings) == 0 || len(fp.Redirects) != 1 || len(fp.Links) != 1 {
		t.Fatalf("secret sent %d times, fp=%+v; want the page, its redirect, a warning and a link", sent.Load(), fp)
	}
	if want := srv.URL + "/start?page=2&access_token=[REDACTED]"; fp.URL != want {
		t.Errorf("URL = %q, want %q", fp.URL, want)
	}
	node, err := task.Store.GetNode(factID)
	if err != nil || node == nil {
		t.Fatalf("fact: %+v, %v", node, err)
	}
	if strings.Contains(string(node.Payload), secret) {
		t.Errorf("fact holds the secret: %s", node.Payload)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		found = found || strings.HasPrefix(a.Summary, "Target fingerprint warning: ")
		detail, err := task.Store.ActivityDetail(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(a.Summary+detail, secret) {
			t.Errorf("activity holds the secret: %q %q", a.Summary, detail)
		}
	}
	if !found {
		t.Errorf("no fingerprint warning in %+v", acts)
	}
}

// A URL block rule applies to the goal URL as written and as it is sent, which
// drops the credentials.
func TestFingerprintURLRuleMatchesEitherSpelling(t *testing.T) {
	for _, name := range []string{"as written", "as sent"} {
		t.Run(name, func(t *testing.T) {
			g := newGateServer(t)
			on := true
			task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
			srv, hits, _, _ := countingServer(t)
			sent := srv.URL + "/private"
			goal := strings.Replace(sent, "://", "://u:p%77@", 1)
			pattern := map[string]string{"as written": goal, "as sent": sent}[name]
			rule, err := g.m.pg.CreateAssetInterceptRule("exact_url", pattern, "test", true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = g.m.pg.DeleteAssetInterceptRule(rule.ID) })

			fp, _, err := g.s.FingerprintTarget(t.Context(), task, goal)
			if err == nil || fp != nil || !strings.Contains(err.Error(), intercept.TargetRuleBlocked) || hits.Load() != 0 {
				t.Fatalf("rule %q: fp=%+v err=%v hits=%d, want a block", pattern, fp, err, hits.Load())
			}
		})
	}
}

// An IPv6 literal goal is read from the task text and fetched, with the sandbox
// off and with it required and the address in the task scope.
func TestFingerprintTargetIPv6Literal(t *testing.T) {
	for _, sandboxed := range []bool{false, true} {
		t.Run("sandbox="+strconv.FormatBool(sandboxed), func(t *testing.T) {
			skipWithoutDSN(t)
			ln, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Skipf("IPv6 loopback is not available: %v", err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/app" && r.URL.Path != "/login" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<title>IPv6 Target</title>`))
			}))
			_ = srv.Listener.Close()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()
			if sandboxed {
				setTestSandboxRequired(t)
			}

			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if m.pg == nil {
				db.SkipNoPG(t)
			}
			ctx, cancel := context.WithCancel(context.Background())
			s := New(ctx, m, "", m.dir, m.dir)
			t.Cleanup(func() { stopTestServer(t, s, cancel) })

			// "flag" turns on the extra path probes, which rebuild the origin.
			off := false
			task, err := m.CreateTaskWithOptions("fp-ipv6", "Capture the flag on [the app]("+srv.URL+"/app).", db.TaskCreateOptions{TargetGate: &off})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
			if sandboxed {
				tid, err := strconv.ParseInt(task.ID, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.assets.AddOperatorScope(tid, "cidr", "::1/128", "test"); err != nil {
					t.Fatal(err)
				}
			}

			fp, fid, err := s.FingerprintTarget(ctx, task, "")
			if err != nil || fp == nil || fid <= 0 {
				t.Fatalf("fingerprint of %s: fp=%+v fid=%d err=%v", srv.URL, fp, fid, err)
			}
			if fp.URL != srv.URL+"/app" || fp.Status != http.StatusOK || fp.Title != "IPv6 Target" || fp.ProbePaths["/login"] != http.StatusOK {
				t.Fatalf("fingerprint of %s: %+v", srv.URL, fp)
			}
		})
	}
}
