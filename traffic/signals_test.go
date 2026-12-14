package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func makeTestJWT(header, payload map[string]any, sig string) string {
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + "." + sig
}

func gzipBytes(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTrafficSignalsDetectorsAndRedaction(t *testing.T) {
	tr, _ := openTraffic(t)
	noneJWT := makeTestJWT(map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "alice"}, "secret-sig-value")
	jkuJWT := makeTestJWT(map[string]any{"alg": "RS256", "jku": "https://evil.example/jwks.json", "kid": "../../etc/passwd"}, map[string]any{"sub": "bob"}, "secret-sig-2")
	awsSecret := "AKIAIOSFODNN7EXAMPLE"
	ghSecret := "ghp_1234567890abcdefghijklmnopqrstuvwxyz"

	fixtures := []ExternalExchange{
		{
			// 1. CORS reflected cross-origin + credentials + weak JWT (alg:none, missing exp)
			Method: "GET",
			URL:    "https://app.example.test/api/me",
			RequestHeaders: map[string]string{
				"Origin":        "https://attacker.example",
				"Authorization": "Bearer " + noneJWT,
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://attacker.example",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"user":"alice"}`,
		},
		{
			// Same-origin CORS must NOT flag as cors_misconfig.
			Method: "GET",
			URL:    "https://app.example.test/api/same-origin",
			RequestHeaders: map[string]string{
				"Origin": "https://app.example.test",
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://app.example.test",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// 2. Weak JWT with jku + path traversal kid + missing cookie flags (session cookie vs csrf)
			Method: "POST",
			URL:    "https://app.example.test/api/login",
			RequestHeaders: map[string]string{
				"Authorization": "Bearer " + jkuJWT,
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
				"Set-Cookie":   "session_id=SUPER_SECRET_COOKIE_VAL; Path=/",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// 3. SQL error disclosure + reflected HTML attr with unescaped metacharacters (gzipped)
			Method: "GET",
			URL:    "https://app.example.test/search?q=probe%22%3E%3Cimg&password=MY_SUPER_SECRET_PASSWORD",
			Status: 500,
			ResponseHeaders: map[string]string{
				"Content-Type":     "text/html; charset=utf-8",
				"Content-Encoding": "gzip",
			},
			ResponseBody: gzipBytes(t, `<html><body><input value="probe"><img">ERROR: syntax error at or near "probe" MY_SUPER_SECRET_PASSWORD</body></html>`),
		},
		{
			// 4. Reflected parameter in Location redirect header + script block
			Method: "GET",
			URL:    "https://app.example.test/redirect?next=https://evil.example/landing&cb=callbackMarker99",
			Status: 302,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/html",
				"Location":     "https://evil.example/landing",
			},
			ResponseBody: `<html><script>var x = "callbackMarker99";</script></html>`,
		},
		{
			// 5. Exposed JS source map directive + redacted secrets
			Method: "GET",
			URL:    "https://app.example.test/static/app.js",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/javascript",
			},
			ResponseBody: "const cfg = {aws: '" + awsSecret + "', gh: '" + ghSecret + "'};\n//# sourceMappingURL=app.js.map\n",
		},
		{
			// 6. Served .js.map file
			Method: "GET",
			URL:    "https://app.example.test/static/app.js.map",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
			},
			ResponseBody: `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`,
		},
		{
			// 7. Duplicate CORS hit to verify deduplication count increments.
			Method: "GET",
			URL:    "https://app.example.test/api/me",
			RequestHeaders: map[string]string{
				"Origin": "https://attacker2.example",
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://attacker2.example",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"user":"alice"}`,
		},
		{
			// 8. Different host must not appear in app.example.test report.
			Method: "GET",
			URL:    "https://other.example.test/leak",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
			},
			ResponseBody: awsSecret,
		},
	}

	for _, f := range fixtures {
		if err := tr.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 8 {
		t.Fatalf("scanned = %d, want 8 (excluding other.example.test)", rep.Scanned)
	}
	rawJSON, _ := json.Marshal(rep)
	text := string(rawJSON)

	// No raw secrets, JWT tokens, passwords, or cookie values may ever leak.
	for _, forbidden := range []string{awsSecret, ghSecret, noneJWT, jkuJWT, "secret-sig-value", "SUPER_SECRET_COOKIE_VAL", "MY_SUPER_SECRET_PASSWORD"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("passive signal output leaked sensitive value %q: %s", forbidden, text)
		}
	}

	find := func(kind, param, ctx string) *PassiveSignal {
		for i := range rep.Signals {
			s := &rep.Signals[i]
			if s.Kind == kind && (param == "" || s.Param == param) && (ctx == "" || s.Context == ctx) {
				return s
			}
		}
		return nil
	}

	cors := find("cors_misconfig", "Access-Control-Allow-Origin", "reflected_origin_with_credentials")
	if cors == nil || cors.Severity != "high" || cors.Count != 2 || cors.SampleID == "" {
		t.Fatalf("expected deduped high cors_misconfig count=2, got %+v (all=%+v)", cors, rep.Signals)
	}
	if find("cors_misconfig", "", "") != nil {
		for _, s := range rep.Signals {
			if s.Kind == "cors_misconfig" && s.Template == "/api/same-origin" {
				t.Fatalf("same-origin CORS falsely flagged: %+v", s)
			}
		}
	}
	if find("weak_jwt", "Authorization", "alg_none") == nil {
		t.Fatalf("missing alg_none JWT signal: %+v", rep.Signals)
	}
	if find("weak_jwt", "Authorization", "header_jku") == nil {
		t.Fatalf("missing jku JWT signal: %+v", rep.Signals)
	}
	if find("weak_jwt", "Authorization", "suspicious_kid") == nil {
		t.Fatalf("missing suspicious_kid JWT signal: %+v", rep.Signals)
	}
	if find("weak_jwt", "Authorization", "missing_exp") == nil {
		t.Fatalf("missing missing_exp JWT signal: %+v", rep.Signals)
	}
	if find("error_disclosure", "postgres_error", "sql_error") == nil {
		t.Fatalf("missing postgres_error signal (gzipped response): %+v", rep.Signals)
	}
	reflAttr := find("reflected_param", "q", "html_attr")
	if reflAttr == nil || reflAttr.Severity != "high" {
		t.Fatalf("expected high html_attr reflected_param for q, got %+v", reflAttr)
	}
	if find("reflected_param", "password", "") != nil {
		t.Fatal("password parameter must never be reported as reflected_param")
	}
	if find("reflected_param", "next", "redirect_header") == nil {
		t.Fatalf("missing redirect_header reflection for next: %+v", rep.Signals)
	}
	if find("reflected_param", "cb", "script_block") == nil {
		t.Fatalf("missing script_block reflection for cb: %+v", rep.Signals)
	}
	awsSig := find("secret_leak", "aws_access_key", "response_body")
	if awsSig == nil || !strings.Contains(awsSig.Detail, "AKIA****MPLE") {
		t.Fatalf("expected redacted aws_access_key secret_leak, got %+v", awsSig)
	}
	if find("secret_leak", "github_token", "response_body") == nil {
		t.Fatalf("missing github_token secret_leak: %+v", rep.Signals)
	}
	if find("sourcemap_exposed", "", "js_directive") == nil {
		t.Fatalf("missing js_directive sourcemap signal: %+v", rep.Signals)
	}
	if find("sourcemap_exposed", "", "map_file") == nil {
		t.Fatalf("missing map_file sourcemap signal: %+v", rep.Signals)
	}
	if find("cookie_flags", "session_id", "missing_flags") == nil {
		t.Fatalf("missing cookie_flags for session_id: %+v", rep.Signals)
	}

	// Verify severity-first ordering (all high before medium before low).
	lastRank := -1
	for _, s := range rep.Signals {
		r := severityRank(s.Severity)
		if r < lastRank {
			t.Fatalf("signals out of severity order: %+v", rep.Signals)
		}
		lastRank = r
	}

	// Verify limit truncation.
	capped, err := tr.Signals(context.Background(), "app.example.test", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Signals) != 3 || !capped.SignalTruncated || capped.SignalCount != rep.SignalCount {
		t.Fatalf("capped report = %+v, want 3 truncated out of %d", capped, rep.SignalCount)
	}
}

func TestTrafficSignalsToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var tool actool.CoreTool
	for _, candidate := range tr.Tools() {
		if candidate.Name() == "traffic_signals" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("traffic_signals missing from Traffic.Tools()")
	}
	if !tool.IsReadOnly(json.RawMessage(`{"host":"app.example.test"}`)) {
		t.Fatal("traffic_signals must be read-only")
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"empty.example.test"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No passive signals") {
		t.Fatalf("empty traffic_signals call = (%v, %s)", err, res.Flatten())
	}
}
