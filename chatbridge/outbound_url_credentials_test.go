package chatbridge

import (
	"strings"
	"testing"
)

// TestSafeTextMasksCredentialsWithReservedCharacters pins the leak: a password
// that contains an unencoded '#' or '?' (or '/'), the way a pasted DSN carries
// it, ended the userinfo run the pattern allowed, so the whole credential went
// to the chat app.
func TestSafeTextMasksCredentialsWithReservedCharacters(t *testing.T) {
	const secret = "pa#ssw0rd"
	for _, in := range []string{
		"see https://user:" + secret + "@example.com/x",
		"see https://user:pa?ssw0rd@example.com/x",
		"see https://user:pa/ssw0rd@example.com/x",
		"see postgres://u:" + secret + "@db.example/x",
		"see ftp://u:" + secret + "@files.example/dir",
	} {
		got := SafeText(in, nil, 0)
		if strings.Contains(got, "pa#ssw0rd") || strings.Contains(got, "pa?ssw0rd") || strings.Contains(got, "pa/ssw0rd") {
			t.Errorf("SafeText(%q) = %q leaks the credential", in, got)
		}
		if !strings.Contains(got, Redacted+"@") {
			t.Errorf("SafeText(%q) = %q, want the userinfo replaced", in, got)
		}
	}
}

// TestSafeTextKeepsOrdinaryURLs keeps what the pattern must not touch: a port,
// a path, an '@' in a path and a colon-less token userinfo.
func TestSafeTextKeepsOrdinaryURLs(t *testing.T) {
	for _, in := range []string{
		"see https://example.com:8080/x",
		"see https://example.com/a@b",
		"see https://example.com/a:b",
		"mail me at someone@example.com",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
	// A bare token in the user part is still a credential.
	if got, want := SafeText("see https://tokenvalue@example.com/x", nil, 0), "see https://[redacted]@example.com/x"; got != want {
		t.Errorf("SafeText = %q, want %q", got, want)
	}
	// A userinfo with a port after the password still masks just the userinfo.
	if got, want := SafeText("see https://user:pass@example.com:8443/x", nil, 0), "see https://[redacted]@example.com:8443/x"; got != want {
		t.Errorf("SafeText = %q, want %q", got, want)
	}
}
