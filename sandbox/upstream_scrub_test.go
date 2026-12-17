package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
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
	p := newPolicyWithUpstream(t, "http://u:"+pw+"@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	var ref *UpstreamRefused
	if !errors.As(err, &ref) {
		t.Fatalf("want an upstream refusal, got %v", err)
	}
	if strings.Contains(ref.Summary, basic) || strings.Contains(ref.Summary, pw) {
		t.Fatalf("refusal summary leaks the credential: %q", ref.Summary)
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
