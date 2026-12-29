package evidence

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func stagePoCBlob(t *testing.T, dir string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	sub := filepath.Join(dir, "blobs", hash[:2])
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, hash+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return hash
}

func makePoCBinding(t *testing.T, dir string, findingID, bindingID int64, role, method, rawURL, reqHead, respHead string, status int, ct string, reqBody, respBody []byte) db.FindingTrafficBinding {
	t.Helper()
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: fmt.Sprintf("ex-%d", bindingID),
		CapturedAt:      1700000000,
		URL:             rawURL,
		Method:          method,
		Status:          status,
		ContentType:     ct,
		ReqHead:         reqHead,
		RespHead:        respHead,
		ReqHash:         stagePoCBlob(t, dir, reqBody),
		RespHash:        stagePoCBlob(t, dir, respBody),
		ReqLen:          int64(len(reqBody)),
		RespLen:         int64(len(respBody)),
		CreatedAt:       time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	return db.FindingTrafficBinding{
		ID:         bindingID,
		FindingID:  findingID,
		SnapshotID: snap.ID,
		Role:       role,
		Note:       role + " note",
		Position:   int(bindingID),
		CreatedAt:  snap.CreatedAt,
		Snapshot:   snap,
	}
}

func TestBuildPoCBundleNarrativeOnly(t *testing.T) {
	t.Parallel()
	f := &db.DBFinding{
		ID:        10,
		Name:      "Unbound Finding",
		VulnClass: "logic_bug",
		Severity:  "medium",
		Summary:   "Observed via manual CLI output.",
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	b, err := BuildPoCBundle(f, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if b.Schema != PoCBundleSchema {
		t.Fatalf("schema = %q, want %q", b.Schema, PoCBundleSchema)
	}
	if b.Completeness != PoCCompletenessNarrativeOnly {
		t.Fatalf("completeness = %q, want %q", b.Completeness, PoCCompletenessNarrativeOnly)
	}
	if !slices.Contains(b.Warnings, "no_bound_traffic") {
		t.Fatalf("warnings = %v, want no_bound_traffic", b.Warnings)
	}
	if b.Steps == nil || len(b.Steps) != 0 {
		t.Fatalf("steps = %#v, want empty non-nil slice", b.Steps)
	}
}

func TestBuildPoCBundleOrderingAssertionsCompressionAndCaps(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// Compress proof response with gzip to confirm safe decompression.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"error":"You have an error in your SQL syntax near quote","detail":"unclosed string","email":"victim@corp.example","request_id":"550e8400-e29b-41d4-a716-446655440000","timestamp":"2026-06-01T12:00:00Z","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SecretSignature999"}`))
	_ = gzw.Close()

	// Compress baseline response with zlib deflate.
	var zlBuf bytes.Buffer
	zlw := zlib.NewWriter(&zlBuf)
	_, _ = zlw.Write([]byte(`{"status":"ok","items":[{"id":1,"title":"Public item"}]}`))
	_ = zlw.Close()

	// Put proof BEFORE baseline in input order to verify baseline is sorted first.
	proofBinding := makePoCBinding(t, dir, 42, 2, "proof", "GET",
		"https://app.example.test:8443/search?q=1%27+OR+1=1--",
		"GET /search?q=1%27+OR+1=1-- HTTP/1.1\r\nHost: app.example.test:8443\r\nConnection: keep-alive\r\nContent-Length: 0\r\nTransfer-Encoding: identity\r\nProxy-Connection: keep-alive\r\nAccept-Encoding: gzip, br\r\nAccept: application/json\r\nX-Trace: clean-value\r\n\r\n",
		"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip\r\n\r\n",
		500, "application/json", nil, gzBuf.Bytes(),
	)
	baseBinding := makePoCBinding(t, dir, 42, 1, "baseline", "GET",
		"https://app.example.test:8443/search?q=widget",
		"GET /search?q=widget HTTP/1.1\r\nHost: app.example.test:8443\r\nAccept: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: deflate\r\n\r\n",
		200, "application/json", nil, zlBuf.Bytes(),
	)

	f := &db.DBFinding{
		ID:                 42,
		Name:               "SQL Injection in /search",
		VulnClass:          "sqli",
		Severity:           "critical",
		PoELevel:           3,
		VerificationStatus: "verified",
		Summary:            "Quote triggers database syntax error.",
		TrafficBindings:    []db.FindingTrafficBinding{proofBinding, baseBinding},
	}

	b, err := BuildPoCBundle(f, store, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if b.Completeness != PoCCompletenessExecutable {
		t.Fatalf("completeness = %q, want %q (warnings=%v)", b.Completeness, PoCCompletenessExecutable, b.Warnings)
	}
	if b.TargetOrigin != "https://app.example.test:8443" {
		t.Fatalf("target_origin = %q", b.TargetOrigin)
	}
	if len(b.Steps) != 2 {
		t.Fatalf("got %d steps, want 2", len(b.Steps))
	}
	if b.Steps[0].Role != "baseline" || b.Steps[1].Role != "proof" {
		t.Fatalf("step roles = [%s, %s], want [baseline, proof]", b.Steps[0].Role, b.Steps[1].Role)
	}
	// Hop-by-hop headers must be stripped.
	for _, h := range b.Steps[1].Headers {
		lower := strings.ToLower(h.Name)
		if lower == "host" || lower == "connection" || lower == "content-length" || lower == "transfer-encoding" || strings.HasPrefix(lower, "proxy-") || lower == "accept-encoding" {
			t.Fatalf("hop-by-hop header %q survived", h.Name)
		}
	}
	// Proof assertions must capture status, content-type, SQL error signature, and exclude PII/UUID/timestamp/JWT.
	exp := b.Steps[1].Expected
	if exp.StatusCode != 500 || exp.ContentTypePrefix != "application/json" || exp.MinResponseBytes <= 0 {
		t.Fatalf("unexpected proof assertion: %+v", exp)
	}
	if len(exp.BodyContains) == 0 || !slices.ContainsFunc(exp.BodyContains, func(m string) bool { return strings.Contains(m, "SQL syntax") }) {
		t.Fatalf("expected SQL syntax marker in %v", exp.BodyContains)
	}
	for _, m := range exp.BodyContains {
		for _, forbidden := range []string{"victim@corp.example", "550e8400", "2026-06-01", "eyJhbGci", "SecretSignature999", "request_id"} {
			if strings.Contains(m, forbidden) {
				t.Fatalf("volatile/PII/secret substring %q leaked into assertion marker %q", forbidden, m)
			}
		}
	}
}

func TestDecodeHTTPBodyGzipBombCapped(t *testing.T) {
	t.Parallel()
	// 2 MiB of zeros compresses into a few kilobytes; DecodeHTTPBody must cap at PoCMaxBodyBytes.
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	_, _ = gzw.Write(bytes.Repeat([]byte("A"), 2<<20))
	_ = gzw.Close()

	out, truncated, err := DecodeHTTPBody("gzip", bytes.NewReader(buf.Bytes()), PoCMaxBodyBytes)
	if err != nil {
		t.Fatalf("DecodeHTTPBody failed: %v", err)
	}
	if !truncated || len(out) != PoCMaxBodyBytes {
		t.Fatalf("got len=%d truncated=%v, want len=%d truncated=true", len(out), truncated, PoCMaxBodyBytes)
	}
}

func TestBuildPoCBundleCapsStepsAndBinaryBody(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	var bindings []db.FindingTrafficBinding
	for i := 1; i <= 20; i++ {
		reqBody := []byte(nil)
		method := "GET"
		if i == 1 {
			method = "POST"
			reqBody = []byte{0x00, 0xff, 0x01, 0x02, 'B', 'I', 'N'}
		}
		bindings = append(bindings, makePoCBinding(t, dir, 77, int64(i), "proof", method,
			fmt.Sprintf("https://cap.example.test/step/%d", i),
			fmt.Sprintf("%s /step/%d HTTP/1.1\r\nHost: cap.example.test\r\n\r\n", method, i),
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
			200, "text/plain", reqBody, []byte("step response marker ok"),
		))
	}

	b, err := BuildPoCBundle(&db.DBFinding{ID: 77, Name: "Many Steps", Severity: "low", TrafficBindings: bindings}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Steps) != PoCMaxSteps {
		t.Fatalf("got %d steps, want cap %d", len(b.Steps), PoCMaxSteps)
	}
	for _, wantWarn := range []string{"steps_truncated", "binary_body_base64", "non_idempotent_method"} {
		if !slices.Contains(b.Warnings, wantWarn) {
			t.Fatalf("warnings %v missing %q", b.Warnings, wantWarn)
		}
	}
	if !b.Steps[0].Mutating || b.Steps[0].BodyBase64 == "" || b.Steps[0].BodyText != "" {
		t.Fatalf("expected binary mutating step 0: %+v", b.Steps[0])
	}
}

func TestBuildPoCBundleZeroSecretLeak(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	secrets := []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999",
		"COOKIE_SECRET_VALUE_A",
		"COOKIE_SECRET_VALUE_B",
		"CSRF_VAL_A",
		"sk_live_STRIPE_SECRET_KEY_1234567890",
		"AUTH_TOKEN_SECRET_XYZ",
		"CSRF_TOKEN_SECRET_UVW",
		"ghp_GITHUBTOKEN1234567890abcdef123456",
		"MyQueryPassword99!",
		"AKIAIOSFODNN7EXAMPLE",
		"JsonPassword99!",
		"NestedKey99!",
		"NestedTok99!",
		"FormPassword99!",
		"FormCsrf99!",
		"UrlUserPass99",
		"victim@corp.example",
	}

	step0ReqBody := []byte(`{"username":"alice","password":"JsonPassword99!","apiKey":"NestedKey99!","nested":{"accessToken":"NestedTok99!"}}`)
	step1ReqBody := []byte(`user=bob&passwd=FormPassword99!&csrf_token=FormCsrf99!`)
	respBody := []byte(`{"role":"superuser","email":"victim@corp.example","token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999"}`)

	b0 := makePoCBinding(t, dir, 55, 10, "baseline", "POST",
		"https://admin:UrlUserPass99@api.example.test/v1/account?password=MyQueryPassword99!&api_key=AKIAIOSFODNN7EXAMPLE&safe=hello",
		"POST /v1/account HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999\r\nCookie: sid=COOKIE_SECRET_VALUE_A; csrf=CSRF_VAL_A\r\nX-API-Key: sk_live_STRIPE_SECRET_KEY_1234567890\r\nX-Auth-Token: AUTH_TOKEN_SECRET_XYZ\r\nX-CSRF-Token: CSRF_TOKEN_SECRET_UVW\r\nX-Custom-Header: ghp_GITHUBTOKEN1234567890abcdef123456\r\nReferer: https://api.example.test/login?token=AUTH_TOKEN_SECRET_XYZ\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", step0ReqBody, respBody,
	)
	b1 := makePoCBinding(t, dir, 55, 11, "proof", "POST",
		"https://api.example.test/v1/account/2",
		"POST /v1/account/2 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999\r\nCookie: sid=COOKIE_SECRET_VALUE_B\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", step1ReqBody, respBody,
	)

	f := &db.DBFinding{
		ID:                  55,
		Name:                "IDOR on /v1/account",
		VulnClass:           "idor",
		Severity:            "high",
		Summary:             "Reproduced with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999",
		ConfidenceRationale: "Exposed superuser role using Cookie: sid=COOKIE_SECRET_VALUE_B",
		TrafficBindings:     []db.FindingTrafficBinding{b0, b1},
	}

	bundle, err := BuildPoCBundle(f, store, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Completeness != PoCCompletenessPartial {
		t.Fatalf("completeness = %q, want partial", bundle.Completeness)
	}
	if !slices.Contains(bundle.Warnings, "credentials_parameterized") {
		t.Fatalf("warnings = %v, want credentials_parameterized", bundle.Warnings)
	}

	// Identical Authorization across steps must deduplicate to ONE param; distinct cookies must get TWO params.
	authCount, cookieCount := 0, 0
	for _, p := range bundle.Parameters {
		switch strings.ToLower(p.HeaderName) {
		case "authorization":
			authCount++
			if !slices.Equal(p.StepIndices, []int{0, 1}) {
				t.Fatalf("deduplicated auth param step indices = %v, want [0, 1]", p.StepIndices)
			}
		case "cookie":
			cookieCount++
		}
	}
	if authCount != 1 || cookieCount != 2 {
		t.Fatalf("auth params = %d (want 1), cookie params = %d (want 2); all params = %+v", authCount, cookieCount, bundle.Parameters)
	}

	pocJSON, err := MarshalPoCBundleJSON(bundle)
	if err != nil {
		t.Fatal(err)
	}
	reproPY := RenderReproPython(bundle)
	reproSH := RenderReproShell(bundle)

	for _, sec := range secrets {
		if strings.Contains(string(pocJSON), sec) {
			t.Fatalf("secret %q leaked into poc.json", sec)
		}
		if strings.Contains(reproPY, sec) {
			t.Fatalf("secret %q leaked into repro.py", sec)
		}
		if strings.Contains(reproSH, sec) {
			t.Fatalf("secret %q leaked into repro.sh", sec)
		}
	}
	// Non-secret query parameter must remain intact.
	if !strings.Contains(bundle.Steps[0].Path, "safe=hello") {
		t.Fatalf("non-secret query param was damaged: %q", bundle.Steps[0].Path)
	}
}

func TestRenderReproHostileSyntaxAndInjectionSafety(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	hostileBody := "'''\nimport os; os.system('touch /tmp/pwned')\n\"\"\" \\ $(id) `whoami` ; rm -rf / | {{ARTEX_POC_FAKE_99}} \u2028\u2029\n"
	b := makePoCBinding(t, dir, 99, 1, "proof", "POST",
		"https://hostile.example.test/p?q=%27%27%27%24%28id%29%60uname%60&x=a%27b%22c",
		"POST /p?q=%27%27%27 HTTP/1.1\r\nHost: hostile.example.test\r\nX-Hostile: '\"'''\"\"\" $(id) `id` ; \\ {{ARTEX_POC_FAKE_99}}\r\nCookie: s=RAW_COOKIE_99\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", []byte(hostileBody), []byte("hostile response ''' \"\"\" $(id) `uname` \\ marker_ok"),
	)
	f := &db.DBFinding{
		ID:              99,
		Name:            "XSS ''' \"\"\"\nimport os; os.system('id') #\u2028$(whoami)",
		VulnClass:       "xss",
		Severity:        "high",
		TrafficBindings: []db.FindingTrafficBinding{b},
	}

	bundle, err := BuildPoCBundle(f, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	py := RenderReproPython(bundle)
	sh := RenderReproShell(bundle)

	if strings.Contains(py, "RAW_COOKIE_99") || strings.Contains(sh, "RAW_COOKIE_99") {
		t.Fatal("raw cookie leaked into hostile repro scripts")
	}
	// Fake attacker placeholder must NOT expand as a shell env var.
	if strings.Contains(sh, "${ARTEX_POC_FAKE_99") {
		t.Fatalf("attacker-supplied fake placeholder expanded into shell env var:\n%s", sh)
	}

	tmp := t.TempDir()
	pyPath := filepath.Join(tmp, "repro.py")
	shPath := filepath.Join(tmp, "repro.sh")
	if err := os.WriteFile(pyPath, []byte(py), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shPath, []byte(sh), 0o700); err != nil {
		t.Fatal(err)
	}

	if pyBin, err := exec.LookPath("python3"); err == nil {
		out, err := exec.Command(pyBin, "-m", "py_compile", pyPath).CombinedOutput()
		if err != nil {
			t.Fatalf("python3 -m py_compile failed: %v\n%s", err, out)
		}
	} else {
		t.Log("python3 not in PATH; skipping py_compile")
	}

	if shBin, err := exec.LookPath("sh"); err == nil {
		out, err := exec.Command(shBin, "-n", shPath).CombinedOutput()
		if err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
		// Mutating script must refuse without ALLOW_MUTATING=1 and exit 2.
		cmd := exec.Command(shBin, shPath)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		err = cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("expected repro.sh mutating refusal exit 2, got err=%v", err)
		}
	} else {
		t.Log("sh not in PATH; skipping sh -n")
	}
}

func TestRenderReproPythonExecuteEndToEnd(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}

	var mode atomic.Int32 // 0 = vulnerable, 1 = patched, 2 = broken baseline (401)
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/auth-item" {
			if r.Header.Get("Cookie") != "sid=FRESH_RUNTIME_SECRET" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			if mode.Load() == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":"superuser","account":"admin-record"}`))
			return
		}
		if r.URL.Path == "/go" {
			if mode.Load() == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("invalid redirect target"))
				return
			}
			w.Header().Set("Location", r.URL.Query().Get("next"))
			w.WriteHeader(http.StatusFound)
			return
		}
		switch mode.Load() {
		case 2:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session expired"}`))
		case 1:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
			} else {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid query parameter"}`))
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
			} else {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote","detail":"unclosed string"}`))
			}
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1. Unauthenticated SQLi bundle (baseline + proof).
	sqliFinding := &db.DBFinding{
		ID:        101,
		Name:      "SQLi in /search",
		VulnClass: "sqli",
		Severity:  "critical",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 101, 1, "baseline", "GET", "https://orig.example.test/search?q=widget",
				"GET /search?q=widget HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
				200, "application/json", nil, []byte(`{"status":"ok","items":["widget"]}`)),
			makePoCBinding(t, dir, 101, 2, "proof", "GET", "https://orig.example.test/search?q=1%27",
				"GET /search?q=1%27 HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n",
				500, "application/json", nil, []byte(`{"error":"SQL syntax error near quote","detail":"unclosed string"}`)),
		},
	}
	sqliBundle, err := BuildPoCBundle(sqliFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sqliPy := filepath.Join(t.TempDir(), "sqli_repro.py")
	if err := os.WriteFile(sqliPy, []byte(RenderReproPython(sqliBundle)), 0o700); err != nil {
		t.Fatal(err)
	}

	runPy := func(script string, extraEnv []string, args ...string) (int, []byte) {
		t.Helper()
		cmd := exec.Command(pyBin, append([]string{script}, args...)...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, out
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), out
		}
		t.Fatalf("exec failed: %v\n%s", err, out)
		return -1, out
	}

	// Vulnerable -> exit 0.
	mode.Store(0)
	code, out := runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 0 || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("vulnerable run: code=%d out=%s", code, out)
	}

	// Patched -> exit 1.
	mode.Store(1)
	code, out = runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 1 || !strings.Contains(string(out), `"verdict": "not_reproduced"`) {
		t.Fatalf("patched run: code=%d out=%s", code, out)
	}

	// Broken baseline (401) -> exit 2 (inconclusive, NOT falsely fixed!).
	mode.Store(2)
	code, out = runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 2 || !strings.Contains(string(out), `"verdict": "inconclusive"`) {
		t.Fatalf("broken baseline run: code=%d out=%s", code, out)
	}

	// 2. Authenticated POST bundle -> tests missing cred exit 2, mutating guard exit 2, and secret non-echo.
	authFinding := &db.DBFinding{
		ID:        102,
		Name:      "Authenticated IDOR",
		VulnClass: "idor",
		Severity:  "high",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 102, 3, "proof", "POST", "https://orig.example.test/auth-item",
				"POST /auth-item HTTP/1.1\r\nHost: orig.example.test\r\nCookie: sid=CAPTURED_OLD_COOKIE\r\nContent-Type: application/json\r\n\r\n",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
				200, "application/json", []byte(`{"id":2}`), []byte(`{"role":"superuser","account":"admin-record"}`)),
		},
	}
	authBundle, err := BuildPoCBundle(authFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	authPy := filepath.Join(t.TempDir(), "auth_repro.py")
	if err := os.WriteFile(authPy, []byte(RenderReproPython(authBundle)), 0o700); err != nil {
		t.Fatal(err)
	}

	// Without --allow-mutating -> exit 2, 0 requests sent.
	beforeHits := hits.Load()
	mode.Store(0)
	code, out = runPy(authPy, []string{"ARTEX_POC_COOKIE_1=sid=FRESH_RUNTIME_SECRET"}, "--base-url", ts.URL, "--json")
	if code != 2 || hits.Load() != beforeHits {
		t.Fatalf("mutating guard failed: code=%d hitsDelta=%d out=%s", code, hits.Load()-beforeHits, out)
	}

	// With --allow-mutating but missing ARTEX_POC_COOKIE_1 -> exit 2, 0 requests sent!
	beforeHits = hits.Load()
	code, out = runPy(authPy, nil, "--base-url", ts.URL, "--allow-mutating", "--json")
	if code != 2 || hits.Load() != beforeHits || !strings.Contains(string(out), "ARTEX_POC_COOKIE_1") {
		t.Fatalf("missing cred guard failed: code=%d hitsDelta=%d out=%s", code, hits.Load()-beforeHits, out)
	}

	// With --allow-mutating and ARTEX_POC_COOKIE_1 -> exit 0 and secret NOT echoed!
	code, out = runPy(authPy, []string{"ARTEX_POC_COOKIE_1=sid=FRESH_RUNTIME_SECRET"}, "--base-url", ts.URL, "--allow-mutating", "--json")
	if code != 0 || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("auth repro vulnerable failed: code=%d out=%s", code, out)
	}
	if strings.Contains(string(out), "FRESH_RUNTIME_SECRET") || strings.Contains(string(out), "CAPTURED_OLD_COOKIE") {
		t.Fatalf("secret echoed in repro.py output: %s", out)
	}

	// 3. Open redirect bundle -> verifies LocationPrefix checked without following redirect.
	redirFinding := &db.DBFinding{
		ID:        103,
		Name:      "Open redirect in /go",
		VulnClass: "open_redirect",
		Severity:  "medium",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 103, 4, "proof", "GET", "https://orig.example.test/go?next=https://evil.example/landing",
				"GET /go?next=https://evil.example/landing HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 302 Found\r\nLocation: https://evil.example/landing\r\n\r\n",
				302, "text/plain", nil, nil),
		},
	}
	redirBundle, err := BuildPoCBundle(redirFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	redirPy := filepath.Join(t.TempDir(), "redir_repro.py")
	if err := os.WriteFile(redirPy, []byte(RenderReproPython(redirBundle)), 0o700); err != nil {
		t.Fatal(err)
	}
	mode.Store(0)
	code, out = runPy(redirPy, nil, "--base-url", ts.URL, "--json")
	if code != 0 {
		t.Fatalf("open redirect vulnerable failed: code=%d out=%s", code, out)
	}
	mode.Store(1)
	code, out = runPy(redirPy, nil, "--base-url", ts.URL, "--json")
	if code != 1 {
		t.Fatalf("open redirect patched failed: code=%d out=%s", code, out)
	}
}

func TestPoCBundleJSONRoundTripDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()
	b := &PoCBundle{
		Schema:       PoCBundleSchema,
		FindingID:    7,
		Title:        "Reflected XSS",
		Severity:     "high",
		Completeness: PoCCompletenessExecutable,
		Steps: []PoCStep{{
			Index:  0,
			Role:   "proof",
			Method: "GET",
			Scheme: "https",
			Host:   "xss.example.test",
			Port:   443,
			Path:   "/q?x=<script>alert(1)</script>",
			Expected: PoCAssertion{
				StatusCode:   200,
				BodyContains: []string{"<script>alert(1)</script>"},
			},
		}},
	}
	raw, err := MarshalPoCBundleJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "<script>alert(1)</script>") {
		t.Fatalf("HTML payload was unexpectedly escaped: %s", raw)
	}
	var decoded PoCBundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Steps) != 1 || decoded.Steps[0].Expected.BodyContains[0] != "<script>alert(1)</script>" {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
	// Ensure base64 decode of embedded Python bundle matches JSON cleanly.
	py := RenderReproPython(b)
	if !strings.Contains(py, "base64.b64decode(_BUNDLE_B64)") {
		t.Fatal("missing safe base64 bundle decoding in repro.py")
	}
	_ = base64.StdEncoding
}
