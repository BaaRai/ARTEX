package sendguard

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/scope"
	"github.com/Autumn-27/artex/internal/plugin/store"
)

func matcher() *scope.Matcher {
	return scope.New([]store.ScopeRule{
		{ID: 1, RuleType: "allow_domain", Pattern: "localhost"},
	})
}

func TestInScopeGetPasses(t *testing.T) {
	v := Check(Request{Method: "GET", URL: "http://localhost:3000/rest/products"}, matcher(), DefaultLimits())
	if !v.Allowed {
		t.Fatalf("expected allowed, blockers: %v", v.Blockers)
	}
	if v.Risk != RiskLow {
		t.Errorf("plain GET risk = %s, want low", v.Risk)
	}
}

func TestHardBlockers(t *testing.T) {
	m := matcher()
	cases := []struct {
		name string
		req  Request
		want string
	}{
		{"out of scope", Request{Method: "GET", URL: "https://evil.test/"}, "out_of_scope"},
		{"delete", Request{Method: "DELETE", URL: "http://localhost:3000/api/Users/1"}, "not allowed"},
		{"scheme", Request{Method: "GET", URL: "ftp://localhost/x"}, "scheme"},
		{"credentials", Request{Method: "GET", URL: "http://user:pass@localhost/"}, "credentials"},
		{"destructive body sql drop", Request{Method: "POST", URL: "http://localhost:3000/rest/q", Body: []byte(`q=DROP TABLE Users`)}, "destructive"},
		{"destructive body sql update", Request{Method: "POST", URL: "http://localhost:3000/rest/q", Body: []byte(`q=UPDATE users SET role='admin'`)}, "destructive"},
		{"destructive url query", Request{Method: "GET", URL: "http://localhost:3000/rest/q?x=1%20UNION%20SELECT%20sleep(10)"}, "destructive"},
		{"destructive header", Request{Method: "GET", URL: "http://localhost:3000/rest/q", Headers: []Header{{Name: "X-Test", Value: "cat /etc/passwd"}}}, "destructive"},
		{"shell body", Request{Method: "POST", URL: "http://localhost:3000/x", Body: []byte(`rm -rf /`)}, "destructive"},
		{"header newline", Request{Method: "GET", URL: "http://localhost:3000/", Headers: []Header{{Name: "X-A", Value: "a\r\nB: c"}}}, "newline"},
		{"bad header name", Request{Method: "GET", URL: "http://localhost:3000/", Headers: []Header{{Name: "X A", Value: "b"}}}, "invalid header"},
		{"sms otp blocked on GET", Request{Method: "GET", URL: "http://localhost:3000/api/sms/send"}, "forbidden"},
		{"captcha blocked on POST", Request{Method: "POST", URL: "http://localhost:3000/api/captcha"}, "forbidden"},
		{"login write blocked", Request{Method: "POST", URL: "http://localhost:3000/api/login", Body: []byte(`{"u":"a"}`)}, "forbidden"},
		{"wallet write blocked", Request{Method: "PUT", URL: "http://localhost:3000/rest/wallet/balance", Body: []byte(`{"balance":1}`)}, "forbidden"},
		{"password reset write blocked", Request{Method: "POST", URL: "http://localhost:3000/api/password/reset", Body: []byte(`{}`)}, "forbidden"},
	}
	for _, c := range cases {
		v := Check(c.req, m, DefaultLimits())
		if v.Allowed {
			t.Errorf("%s: expected blocked", c.name)
			continue
		}
		joined := strings.Join(v.Blockers, " | ")
		if !strings.Contains(joined, c.want) {
			t.Errorf("%s: blockers %q do not mention %q", c.name, joined, c.want)
		}
	}
}

func TestOversizedBody(t *testing.T) {
	body := bytesOf(DefaultLimits().MaxBodyBytes + 1)
	v := Check(Request{Method: "POST", URL: "http://localhost:3000/x", Body: body}, matcher(), DefaultLimits())
	if v.Allowed || !strings.Contains(strings.Join(v.Blockers, " "), "over the") {
		t.Fatalf("oversized body must be blocked: %+v", v)
	}
}

func TestRiskTiers(t *testing.T) {
	m := matcher()
	post := Check(Request{Method: "POST", URL: "http://localhost:3000/api/search",
		Headers: []Header{{Name: "Authorization", Value: "Bearer x"}}}, m, DefaultLimits())
	if !post.Allowed || post.Risk != RiskMedium {
		t.Errorf("POST with credentials = %+v, want allowed medium", post)
	}
	adminPost := Check(Request{Method: "POST", URL: "http://localhost:3000/api/admin/query",
		Headers: []Header{{Name: "Authorization", Value: "Bearer x"}}, Body: []byte(`{"q":"1"}`)}, m, DefaultLimits())
	if !adminPost.Allowed || adminPost.Risk != RiskHigh {
		t.Errorf("admin POST = %+v, want allowed high", adminPost)
	}
	if len(post.Warnings) == 0 || len(adminPost.Warnings) == 0 {
		t.Errorf("risky requests should carry warnings: post=%v admin=%v", post.Warnings, adminPost.Warnings)
	}
}

func TestOutOfBandApprovalLifecycle(t *testing.T) {
	dir := t.TempDir()
	req := Request{Method: "GET", URL: "http://localhost:3000/rest/products"}
	id := "0123456789abcdef"
	pend := PendingApproval{
		ID: id, RequestHash: RequestHash(req), Method: req.Method, URL: req.URL,
		Purpose: "check endpoint", ExpectedResult: "200", RiskNotes: "read-only",
		Verdict:   Verdict{Allowed: true, Risk: RiskLow},
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := SavePending(dir, pend); err != nil {
		t.Fatal(err)
	}
	// Non-TTY must be rejected when requireTTY=true
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	if _, err := ApproveInteractive(dir, id, r, &bytes.Buffer{}, true); err == nil || !strings.Contains(err.Error(), "TTY") {
		t.Fatalf("piped stdin must be rejected when requireTTY=true, got %v", err)
	}
	r.Close()

	// Consuming before human approval must fail
	if err := ConsumeApproved(dir, id, "anything", req); err == nil || !strings.Contains(err.Error(), "NOT been approved") {
		t.Fatalf("unapproved consume must fail, got %v", err)
	}

	// Interactive approval (simulated with requireTTY=false in unit test)
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.WriteString("APPROVE\n")
	w2.Close()
	rec, err := ApproveInteractive(dir, id, r2, &bytes.Buffer{}, false)
	r2.Close()
	if err != nil {
		t.Fatalf("ApproveInteractive: %v", err)
	}
	// Tampered request hash must fail
	tampered := Request{Method: "GET", URL: "http://localhost:3000/rest/other"}
	if err := ConsumeApproved(dir, id, rec.Token, tampered); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("tampered request must fail, got %v", err)
	}
	// Single-use: already consumed even after failure
	if err := ConsumeApproved(dir, id, rec.Token, req); err == nil {
		t.Fatalf("second consume must fail")
	}
}

func bytesOf(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return b
}
