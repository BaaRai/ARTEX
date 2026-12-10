package redact

import (
	"strings"
	"testing"
)

func TestTextRedactsSecrets(t *testing.T) {
	in := `GET /login HTTP/1.1
Authorization: Bearer abcdef123456
Cookie: session=deadbeef
Host: example.com

{"username":"alice","password":"hunter2","phone":"13812345678","id_card":"110101199001011234","api_key":"sk-abcdefghijklmnop12345"}
access_token=zzz&remember=1
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA
-----END RSA PRIVATE KEY-----
`
	out := Text(in)
	leaks := []string{"hunter2", "13812345678", "110101199001011234", "abcdef123456", "deadbeef",
		"sk-abcdefghijklmnop12345", "access_token=zzz", "MIIEowIBAAKCAQEA", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi"}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "[REDACTED") {
		t.Errorf("expected redaction markers, got:\n%s", out)
	}
	// Non-secret content survives.
	if !strings.Contains(out, "alice") || !strings.Contains(out, "remember=1") {
		t.Errorf("over-redacted non-secrets:\n%s", out)
	}
}

func TestHeadersOnly(t *testing.T) {
	in := "Cookie: a=b\n{\"password\":\"x\"}"
	out := Headers(in)
	if strings.Contains(out, "a=b") {
		t.Errorf("cookie not redacted: %s", out)
	}
	if !strings.Contains(out, `"password":"x"`) {
		t.Errorf("Headers must not touch bodies: %s", out)
	}
}
