package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// Refusal diagnostics cross a credential boundary: the upstream's status line
// and error page are operator-visible (audit detail, worker 502) and may echo
// what the proxy sent. The password is scrubbed today; the base64 Basic token
// of the same credential is not, and a malformed status line bypasses the
// scrubber entirely.

func TestUpstreamRefusedSummaryScrubsBasicToken(t *testing.T) {
	ln, addr := mustListener(t)
	// The fixture is built from parts: credential-shaped literals do not
	// survive the way to disk verbatim.
	const pw = "token-echo-pw"
	basic := base64.StdEncoding.EncodeToString([]byte("u:" + pw))
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := httpReadRequest(br); err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
		_, _ = c.Write([]byte("upstream saw: Proxy-Authorization: Basic " + basic + " for user u"))
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://u:"+pw+"@"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("want an upstream refusal, got %v", err)
	}
	// The scrubbed summary lives in the audit detail; the worker-visible
	// error is the fixed refusal message and must carry no credential.
	if strings.Contains(err.Error(), basic) || strings.Contains(err.Error(), pw) {
		t.Fatalf("worker-visible error leaks the credential: %v", err)
	}
	var found bool
	for _, m := range readAuditLines(t, *path) {
		if m["decision"] == EgressDecisionUpstreamRefused {
			d, _ := m["detail"].(string)
			if strings.Contains(d, basic) || strings.Contains(d, pw) {
				t.Fatalf("refusal summary leaks the credential: %q", d)
			}
			if strings.Contains(d, "407") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("no upstream_refused audit line carrying the scrubbed summary")
	}
}

// The bounded summary must stay valid UTF-8: a byte cut inside a multi-byte
// rune (the old RuneStart back-up stops at a lone lead byte) produces invalid
// JSON in the audit line.
func TestBriefUpstreamNeverEndsMidRune(t *testing.T) {
	status := strings.Repeat("x", 254) + "€" + "yyy" // cut lands inside the rune
	got := briefUpstream(status, "", "")
	if !utf8.ValidString(got) {
		t.Fatalf("summary ends mid-rune (invalid UTF-8): %q", got)
	}
	if len(got) > upstreamDetailBytes {
		t.Fatalf("summary %d bytes exceeds the bound", len(got))
	}
}

// A server that dies mid-auth is a transport failure, not an explicit
// refusal: UpstreamRefused answers the worker with the 502/0x05 upstream
// shape and audits "upstream_refused", which would misattribute a dead
// connection to the upstream's policy.
func TestUpstreamSocks5AuthTransportErrorNotRefusal(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		a := make([]byte, 2)
		if _, err := io.ReadFull(br, a); err != nil {
			return
		}
		_, _ = io.ReadFull(br, make([]byte, int(a[1]))) // username
		pb := make([]byte, 1)
		if _, err := io.ReadFull(br, pb); err != nil {
			return
		}
		_, _ = io.ReadFull(br, make([]byte, int(pb[0]))) // password
		// Die without answering the auth status.
	}()
	p := newPolicyWithUpstream(t, "socks5://u:***@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a dead auth exchange must fail the dial")
	}
	var ref *UpstreamRefused
	if errors.As(err, &ref) {
		t.Fatalf("a transport failure must not be classified as an upstream refusal: %v", err)
	}
}

func TestUpstreamMalformedStatusLineScrubbed(t *testing.T) {
	ln, addr := mustListener(t)
	const pw = "malformed-line-pw"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// No HTTP/ prefix: the malformed-status path, which must scrub like
		// every other diagnostic even though it is not a refusal.
		_, _ = c.Write([]byte("garbage u:" + pw + " rejected\r\n"))
	}()
	p := newPolicyWithUpstream(t, "http://u:"+pw+"@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a malformed status line must fail the dial")
	}
	if strings.Contains(err.Error(), pw) {
		t.Fatalf("malformed status line leaks the credential: %v", err)
	}
}

// A complete, valid 0xFF greeting reply is the upstream's explicit refusal of
// every offered auth method (RFC 1928), not a transport failure: it must
// classify as UpstreamRefused (upstream_refused audit, 502/0x05 worker shape)
// exactly like the auth-status refusal. Both rejection paths, per review.
func TestUpstreamSocks5GreetingNoAcceptableIsRefusal(t *testing.T) {
	ln, addr := mustListener(t)
	const pw = "0xff-greeting-pw"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := io.ReadFull(br, make([]byte, 3)); err != nil {
			return // the greeting {ver, nmethods, methods...}
		}
		_, _ = c.Write([]byte{0x05, 0xFF})
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "socks5://u:"+pw+"@"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("a valid 0xFF greeting reply is an upstream refusal, got: %v", err)
	}
	// The bounded summary rides the audit line; the worker-visible error
	// is the fixed refusal message.
	var found bool
	for _, m := range readAuditLines(t, *path) {
		if m["decision"] == EgressDecisionUpstreamRefused {
			if d, _ := m["detail"].(string); d != "" && strings.Contains(d, "0xFF") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("the 0xFF refusal must reach the audit with its bounded summary")
	}
}

// Control stripping runs after the pre-bound scrub, so an echo with a control
// character interleaved inside the credential survives ReplaceAll and re-joins
// into the literal secret once the characters are removed. The scrub must run
// again after stripping.
func TestBriefUpstreamScrubAfterControlStrip(t *testing.T) {
	const secret = "interleave-pw"
	s := briefUpstream("HTTP/1.1 403 Forbidden", "denied: interlea\x01ve-pw", secret)
	if strings.Contains(s, secret) {
		t.Fatalf("summary re-joins a scrubbed credential after control stripping: %q", s)
	}
	if !strings.Contains(s, "***") {
		t.Fatalf("the scrub marker must survive control stripping: %q", s)
	}
}

// The textual fallback of redactProxyURL scans only up to the first '/', so a
// userinfo containing '/' (a password fragment) hides the real '@' and the
// raw credential is returned in the parse-failure message.
func TestRedactProxyURLFallbackScansWholeRemainder(t *testing.T) {
	const secret = "fallback-pw"
	// An invalid escape makes url.Parse fail, forcing the textual fallback.
	raw := "http://u:fr/" + secret + "%zz@proxy.example"
	got := redactProxyURL(raw)
	if strings.Contains(got, secret) {
		t.Fatalf("fallback redaction leaks the credential past a '/' in userinfo: %q", got)
	}
}

// A stored value that fails url.Parse AND has no "://" (a corrupted or legacy
// row; every app write path requires a parseable URL) must still not ride a
// parse-failure message with its credential: the no-scheme branch masks the
// user:pass span.
func TestRedactProxyURLNoSchemeStillMasksUserinfo(t *testing.T) {
	const secret = "noscheme-pw"
	got := redactProxyURL("\x01u:" + secret + "@proxy.corp")
	if strings.Contains(got, secret) {
		t.Fatalf("no-scheme parse failure leaks the credential: %q", got)
	}
}

// A password that is a contiguous substring of its own Basic token must not
// survive the scrub: scrubbing the password first breaks the token occurrence
// before the token scrub can match, leaving a base64-recoverable fragment.
// Scrub longest-first.
func TestBriefUpstreamScrubLongestFirst(t *testing.T) {
	const user = "svc"
	const pw = "c3Zj" // the username's own base64: a prefix of the token
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pw))
	s := briefUpstream("HTTP/1.1 407 Proxy Authentication Required", "echo: "+token, pw, token)
	if strings.Contains(s, pw) || strings.Contains(s, token) {
		t.Fatalf("summary leaks a credential form: %q", s)
	}
	if strings.Contains(s, token[4:]) {
		t.Fatalf("summary leaks the recoverable token fragment: %q", s)
	}
}

// A transport failure to the upstream must not name the upstream in the
// worker-visible error (SANDBOX.md: the worker never receives the upstream
// address); the bounded, scrubbed reason rides the proxy-only audit detail.
func TestUpstreamTransportFailureDoesNotNameUpstream(t *testing.T) {
	ln, addr := mustListener(t)
	_ = ln.Close() // nothing listening: the dial itself fails (connection refused)
	const pw = "transport-fail-pw"
	p := newPolicyWithUpstream(t, "http://u:"+pw+"@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a dead upstream must fail the dial")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("transport failure must keep the upstream sentinel: %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("worker-visible error names the upstream address: %v", err)
	}
	if strings.Contains(err.Error(), pw) {
		t.Fatalf("worker-visible error carries the credential: %v", err)
	}
}
