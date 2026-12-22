package sourceintel

import (
	"strings"
	"testing"
)

// A credential reaches a fact or a prompt through whatever text carried it, so
// the scrubber has to know every shape the carriers use, not only the token
// literals of one vendor. Each case below is a shape seen in captured traffic,
// source, or scanner output; the raw value must not survive and the marker must
// be present.
func TestRedactSecretsCoversEveryCredentialShape(t *testing.T) {
	const (
		awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		openAI    = "sk-proj-9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef"
		anthropic = "sk-ant-api03-9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
		gitlab    = "glpat-AbCdEfGhIjKlMnOpQrSt"
		npm       = "npm_9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456"
		hf        = "hf_9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456"
		google    = "ya29.a0AfH6SMBx9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
		sendgrid  = "SG.9aBcDeFgHiJkLmNoPqRsT.9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789aBc"
		digital   = "dop_v1_9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef0123456789abcd"
		shopify   = "shpat_9aBcDeFgHiJkLmNoPqRsTuVwXyZ01234"
		telegram  = "123456789:AAH9aBcDeFgHiJkLmNoPqRsTuVwXyZ01234"
		sessionID = "9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a"
	)
	cases := []struct {
		name string
		in   string
		raw  string
	}{
		{"set-cookie header", "Set-Cookie: session=" + sessionID + "; Path=/; HttpOnly", sessionID},
		{"cookie header", "Cookie: sid=" + sessionID + "; theme=dark", sessionID},
		{"unquoted query token", "GET /api/v1/me?access_token=" + sessionID + "&page=2 HTTP/1.1", sessionID},
		{"unquoted form password", "user=bob&password=hunter2&remember=1", "hunter2"},
		{"authorization token scheme", "Authorization: Token " + sessionID, sessionID},
		{"authorization apikey scheme", "Authorization: ApiKey " + sessionID, sessionID},
		{"aws sigv4 header", "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261222/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=" + sessionID, sessionID},
		{"aws secret access key assignment", "aws_secret_access_key=" + awsSecret, awsSecret},
		{"x-api-key header", "X-Api-Key: " + sessionID, sessionID},
		{"openai key", "OPENAI_API_KEY=" + openAI, openAI},
		{"anthropic key", "key " + anthropic + " leaked", anthropic},
		{"gitlab pat", "clone https://oauth2:" + gitlab + "@gitlab.example/x.git", gitlab},
		{"npm token", "//registry.npmjs.org/:_authToken=" + npm, npm},
		{"huggingface token", "use " + hf + " please", hf},
		{"google oauth token", "access " + google, google},
		{"sendgrid key", "SG key " + sendgrid, sendgrid},
		{"digitalocean token", "token " + digital + " here", digital},
		{"shopify token", "admin " + shopify, shopify},
		{"telegram bot token", "https://api.telegram.org/bot" + telegram + "/sendMessage", telegram},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := RedactSecrets(c.in)
			if strings.Contains(out, c.raw) {
				t.Fatalf("credential survived redaction\n input: %s\noutput: %s", c.in, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("no redaction marker in output %q", out)
			}
		})
	}
}

// Redaction runs on text that may already have been redacted once: a fact is
// re-rendered, a snippet is re-bounded, a prompt is rebuilt. A second pass must
// be a no-op rather than mangling the marker or re-exposing neighbours.
func TestRedactSecretsIsIdempotent(t *testing.T) {
	inputs := []string{
		"Authorization: Bearer abcdef0123456789abcdef",
		"Set-Cookie: session=9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a; Path=/",
		"db_password = \"hunter2\"",
		"aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"GET /cb?access_token=9f2a7c4e1b8d3a6f5e0c9b2a7d4e1f8a HTTP/1.1",
	}
	for _, in := range inputs {
		once := RedactSecrets(in)
		if twice := RedactSecrets(once); twice != once {
			t.Fatalf("second pass changed the text\n once: %s\ntwice: %s", once, twice)
		}
	}
}

// A snippet is redacted before it is bounded, so a credential that straddles
// the cut can never leave a readable prefix of itself in the emitted snippet.
func TestBoundSnippetNeverLeavesACredentialPrefix(t *testing.T) {
	secret := "sk-proj-9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef"
	// Place the secret so the rune bound lands inside it.
	in := strings.Repeat("a", 40) + " " + secret
	for _, max := range []int{45, 50, 60, 80, 120} {
		out := BoundSnippet(in, max)
		for n := 12; n <= len(secret); n++ {
			if strings.Contains(out, secret[:n]) {
				t.Fatalf("max=%d: snippet leaks a %d-byte prefix of the credential: %q", max, n, out)
			}
		}
	}
}

// Ordinary prose and credential-free URLs must survive untouched, otherwise the
// scrubber mangles every fact it touches.
func TestRedactSecretsLeavesOrdinaryTextAlone(t *testing.T) {
	inputs := []string{
		"the password policy is documented at /docs/security",
		"GET /api/v1/items?page=2&limit=50 HTTP/1.1",
		"Set-Cookie is documented in RFC 6265",
		"token bucket rate limiter",
	}
	for _, in := range inputs {
		if out := RedactSecrets(in); out != in {
			t.Fatalf("ordinary text was rewritten\n input: %s\noutput: %s", in, out)
		}
	}
}
