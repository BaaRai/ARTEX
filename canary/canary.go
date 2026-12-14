// Package canary implements per-task canary tokens used to prove that text in
// an agent-written finding really came from the target (and not from model
// memory): each task gets a random token that a capture-proxy tampering hook
// plants into the HTML responses of the target, and a finding whose text
// carries its own task's token is marked canary-matched at record time. A
// finding that quotes the token of ANOTHER task is not marked (cross-task
// leakage must not produce a false match).
package canary

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// Prefix identifies a canary token in captured evidence.
const Prefix = "axc-"

// Generate returns a fresh token: "axc-" + 16 lowercase hex chars (64 random
// bits from crypto/rand).
func Generate() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("canary: crypto/rand unavailable: %v", err))
	}
	return Prefix + hex.EncodeToString(b[:])
}

// Contains reports whether tok appears verbatim anywhere in s.
func Contains(s, tok string) bool {
	return tok != "" && strings.Contains(s, tok)
}

// Comment renders the token as the HTML comment planted by the hook.
func Comment(tok string) string { return "<!-- " + tok + " -->" }

// IsHookSource reports whether src is exactly the program HookSource renders
// for some token, which tells the generated canary hook from any other hook.
func IsHookSource(src string) bool {
	_, rest, ok := strings.Cut(src, `const canaryToken = "`)
	tok, _, ok2 := strings.Cut(rest, `"`)
	return ok && ok2 && src == HookSource(tok)
}

// HookSource returns the hookvm Go-subset program that plants Comment(tok)
// before the first </html> (or appends it when the page has no closing tag).
// Non-HTML responses (by Content-Type) and bodies that already carry the
// marker are left untouched. Fail-open by construction: the program only
// reads the response and reassigns resp.Body.
func HookSource(tok string) string {
	return `package hook

import "strings"

const canaryToken = "` + tok + `"

func OnResponse(req *Request, resp *Response) error {
	ct := strings.ToLower(resp.GetHeader("Content-Type"))
	if !strings.HasPrefix(ct, "text/html") {
		return nil
	}
	marker := "<!-- " + canaryToken + " -->"
	b := string(resp.Body)
	if strings.Contains(b, marker) {
		return nil
	}
	i := strings.Index(b, "</html>")
	if i < 0 {
		i = strings.Index(b, "</HTML>")
	}
	if i < 0 {
		resp.Body = []byte(b + marker)
		return nil
	}
	resp.Body = []byte(b[:i] + marker + b[i:])
	return nil
}
`
}
