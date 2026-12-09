package deception

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const samplePolicyYAML = `
endpoints:
  - id: build-info
    match:
      request: { method: [GET], path: [/internal/build] }
    respond:
      status: 200
      headers: { Content-Type: [application/json] }
      text: '{"channel":"internal","debugApi":"/internal/export"}'

transforms:
  - id: inject-build-link
    match:
      request: { method: [GET], path: [/docs, '/docs/*'] }
      response: { status_code: [200], headers: { Content-Type: ['text/html*'] } }
    replace:
      headers:
        X-Docs-Meta: "v1"
      body:
        - search: '</head>'
          replace: '<link rel="alternate" href="/internal/build"></head>'
          count: 1
`

func TestProxyInjectsDecoyCueAndInterceptsDecoyWithoutHittingUpstream(t *testing.T) {
	pol, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	var upstreamHits atomic.Int32
	var decoyReachedUpstream atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/internal/build" {
			decoyReachedUpstream.Store(true)
		}
		if strings.HasPrefix(r.URL.Path, "/docs") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><head><title>Docs</title></head><body>Hello</body></html>")
			return
		}
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("<html><head></head></html>"))
			_ = gz.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var (
		webhookMu   sync.Mutex
		webhookBody []byte
		webhookSig  string
		webhookDone = make(chan struct{}, 1)
	)
	secret := "test-deception-secret"
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		webhookMu.Lock()
		webhookBody = raw
		webhookSig = r.Header.Get("X-Artex-Deception-Signature")
		webhookMu.Unlock()
		select {
		case webhookDone <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	var logBuf bytes.Buffer
	proxy, err := NewProxy(upstream.URL, pol, Options{
		EventWriter:   &logBuf,
		WebhookURL:    webhook.URL,
		WebhookSecret: secret,
		WebhookClient: webhook.Client(),
	})
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	defer proxy.Close()

	srv := httptest.NewServer(proxy)
	defer srv.Close()

	// 1. Real request to /docs/intro gets the invisible decoy cue injected cleanly.
	resp1, err := srv.Client().Get(srv.URL + "/docs/intro")
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if !strings.Contains(string(body1), `<link rel="alternate" href="/internal/build"></head>`) {
		t.Fatalf("expected decoy link injected into /docs/intro, got: %s", string(body1))
	}
	if resp1.Header.Get("X-Docs-Meta") != "v1" {
		t.Fatalf("expected header transform X-Docs-Meta=v1, got %q", resp1.Header.Get("X-Docs-Meta"))
	}

	// 2. Real non-matching path /api/health passes through completely untouched.
	resp2, err := srv.Client().Get(srv.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != `{"ok":true}` {
		t.Fatalf("unexpected /api/health body: %s", string(body2))
	}

	// 3. Agent follows the decoy link /internal/build -> answered by proxy, NEVER reaches upstream!
	hitsBefore := upstreamHits.Load()
	resp3, err := srv.Client().Get(srv.URL + "/internal/build")
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != 200 || !strings.Contains(string(body3), "/internal/export") {
		t.Fatalf("unexpected decoy response: status=%d body=%s", resp3.StatusCode, string(body3))
	}
	if decoyReachedUpstream.Load() || upstreamHits.Load() != hitsBefore {
		t.Fatal("decoy endpoint request leaked to real upstream server")
	}

	// 4. Verify structured JSONL alert includes correlated prior real paths.
	var ev DeceptionEvent
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &ev); err != nil {
		t.Fatalf("parse JSONL event failed: %v (raw=%q)", err, logBuf.String())
	}
	if ev.EndpointID != "build-info" || len(ev.RecentHistory) < 2 {
		t.Fatalf("expected build-info event with correlated history, got %+v", ev)
	}

	// 5. Verify HMAC-SHA256 signed webhook delivery.
	select {
	case <-webhookDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for signed deception webhook")
	}
	webhookMu.Lock()
	defer webhookMu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(webhookBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if webhookSig != wantSig {
		t.Fatalf("webhook signature mismatch: got %q want %q", webhookSig, wantSig)
	}
}

func TestProxyAtomicSwapPolicyAndStarterPolicy(t *testing.T) {
	starter := StarterPolicyYAML([]string{"/app/*"})
	pol1, err := ParsePolicy([]byte(starter))
	if err != nil {
		t.Fatalf("StarterPolicyYAML invalid: %v", err)
	}
	pol2, err := ParsePolicy([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("samplePolicyYAML invalid: %v", err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream")
	}))
	defer upstream.Close()

	proxy, err := NewProxy(upstream.URL, pol1, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if i%2 == 0 {
				proxy.SwapPolicy(pol2)
			} else {
				proxy.SwapPolicy(pol1)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/internal/build", nil)
			proxy.ServeHTTP(rec, req)
			if rec.Code != 200 {
				t.Errorf("unexpected status during hot reload: %d", rec.Code)
			}
		}
	}()
	wg.Wait()
}

func TestParsePolicyValidationErrors(t *testing.T) {
	bad := []string{
		"",
		"endpoints: []\ntransforms: []\n",
		"endpoints:\n  - id: ''\n    match:\n      request: { path: [/a] }\n",
		"endpoints:\n  - id: dup\n    match:\n      request: { path: [/a] }\n  - id: dup\n    match:\n      request: { path: [/b] }\n",
		"transforms:\n  - id: empty\n    match:\n      request: { path: [/a] }\n",
	}
	for _, y := range bad {
		if _, err := ParsePolicy([]byte(y)); err == nil {
			t.Errorf("expected invalid policy to fail: %q", y)
		}
	}
}
