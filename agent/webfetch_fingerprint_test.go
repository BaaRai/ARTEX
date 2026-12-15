package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestWebFetchAppliesBrowserFingerprint proves the WebFetch tool the agents
// build reaches an origin wearing a browser User-Agent. The only thing that
// writes one is the fingerprint package's RoundTripper (see
// profileRoundTripper.RoundTrip): the plain Go client the tool would otherwise
// use sends no User-Agent at all. So a browser UA on the wire means the
// fingerprint layer is wired into the agent WebFetch.
func TestWebFetchAppliesBrowserFingerprint(t *testing.T) {
	pinNoiseOff(t)

	var mu sync.Mutex
	var gotUA, gotChUA, gotPlatform string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotUA = r.UserAgent()
		gotChUA = r.Header.Get("Sec-Ch-Ua")
		gotPlatform = r.Header.Get("Sec-Ch-Ua-Platform")
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	// No proxy, no scope: the tool dials directly, exactly as fp-probe does.
	tools := withWebFetch(t.Context(), nil, "", "")
	res, err := tools[0].Call(t.Context(), json.RawMessage(fetchInputJSON(srv.URL)), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("WebFetch: err=%v result=%q", err, res.Flatten())
	}

	mu.Lock()
	ua, chUA, platform := gotUA, gotChUA, gotPlatform
	mu.Unlock()

	if ua == "" {
		t.Fatal("WebFetch sent no User-Agent; the fingerprint layer is not wired into the agent WebFetch")
	}
	if !strings.Contains(ua, "Mozilla/5.0") {
		t.Fatalf("WebFetch UA = %q, want one of the browser profiles", ua)
	}
	// The Client Hints ride along only for the Chromium families; when one is
	// present the other must be too.
	if (chUA != "") != (platform != "") {
		t.Fatalf("sec-ch-ua and sec-ch-ua-platform must be sent together: ch-ua=%q platform=%q", chUA, platform)
	}
	t.Logf("WebFetch presented User-Agent: %s", ua)
	if chUA != "" {
		t.Logf("WebFetch presented Sec-CH-UA: %s (platform %s)", chUA, platform)
	}
}