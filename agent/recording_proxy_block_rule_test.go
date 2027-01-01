package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// A block rule for loopback is about targets: WebFetch and cve_lookup still reach the
// recording proxy, which listens there, and no target on loopback is reached through it.
func TestLoopbackBlockRuleLeavesTheRecordingProxy(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	rule, err := d.CreateAssetInterceptRule("cidr", "127.0.0.0/8", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })
	f := newHookReachFixture(t)
	scope, _, dialer := dialFixture(t, d, f.taskID)
	ctx := intercept.WithTargetScope(recordingProxyCtx(), scope)

	const first = "http://allowed.example/start"
	proxy, seen := redirectProxy(t, first, "http://127.0.0.1:8787/api/settings")
	registerRecordingProxy(t, proxy.URL)
	hop := proxy.Listener.Addr().String()

	text, isErr := callWebFetch(t, ctx, proxy.URL, "http://allowed.example/page")
	if isErr || !strings.Contains(text, "PROXIED_BODY") {
		t.Fatalf("WebFetch through the recording proxy: isError=%v text=%q", isErr, text)
	}
	if text, isErr = callWebFetch(t, ctx, proxy.URL, first); !isErr || !strings.Contains(text, "blocked redirect") {
		t.Errorf("redirect to loopback: isError=%v text=%q", isErr, text)
	}
	for _, u := range []string{"http://127.0.0.1:8787/", proxy.URL + "/", "http://rebind.example/"} {
		if text, isErr = callWebFetch(t, ctx, proxy.URL, u); !isErr {
			t.Errorf("%s was fetched: %q", u, text)
		}
	}
	if got, want := seen(), []string{"http://allowed.example/page", first}; !slices.Equal(got, want) {
		t.Errorf("the proxy was asked for %q, want %q", got, want)
	}

	c := &cveLookupClient{httpClient: &http.Client{}, policyAware: true}
	client, done, err := c.requestClient(ctx, proxy.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://allowed.example/cve", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("cve_lookup through the recording proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "PROXIED_BODY") {
		t.Errorf("cve_lookup got %q", body)
	}
	for _, a := range dialer.calls() {
		if a != hop {
			t.Errorf("dialled %s, want only the recording proxy %s", a, hop)
		}
	}

	// The mark opens that one address; the gate decides on every other one.
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	marked := intercept.WithRecordingProxyHop(ctx, hop)
	for _, dctx := range []struct {
		name, addr string
		marked     bool
	}{{"another address", other.Listener.Addr().String(), true}, {"without the mark", hop, false}} {
		use := ctx
		if dctx.marked {
			use = marked
		}
		conn, err := intercept.PinnedDialer("WebFetch", true)(use, "tcp", dctx.addr)
		if code, _ := intercept.IsTargetBlocked(err); code != intercept.TargetRuleBlocked {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("%s: err = %v, want %s", dctx.name, err, intercept.TargetRuleBlocked)
		}
	}
}
