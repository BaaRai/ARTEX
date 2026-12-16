package agent

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// clearProxyEnv unsets every proxy-relevant variable so env fallback tests are
// hermetic regardless of the machine they run on.
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
}

// clientProxyFn unwraps the env-dependent proxy decision from a built client so
// tests can assert which URL (or nil) would be used for a given target.
func clientProxyFn(t *testing.T, cli *http.Client) func(*http.Request) (*url.URL, error) {
	t.Helper()
	rt, ok := cli.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("unexpected transport type %T", cli.Transport)
	}
	underlying := rt.base
	if lt, isTimeout := underlying.(*llmTimeoutTransport); isTimeout {
		underlying = lt.base
	}
	tr, ok := underlying.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected base transport type %T", rt.base)
	}
	return tr.Proxy
}

func TestQuotaAwareHTTPClientEmptyProxyUsesEnv(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")

	cli, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := clientProxyFn(t, cli)(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.deepseek.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if u == nil || u.String() != "http://127.0.0.1:3128" {
		t.Fatalf("env HTTPS_PROXY ignored: got %v", u)
	}
}

func TestQuotaAwareHTTPClientEnvRespectsNoProxy(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
	t.Setenv("NO_PROXY", "api.deepseek.com")

	cli, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := clientProxyFn(t, cli)(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.deepseek.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if u != nil {
		t.Fatalf("NO_PROXY not honored: got %v", u)
	}
}

func TestQuotaAwareHTTPClientNoProxyVarsMeansDirect(t *testing.T) {
	clearProxyEnv(t)

	cli, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := clientProxyFn(t, cli)(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.anthropic.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if u != nil {
		t.Fatalf("expected direct (nil proxy), got %v", u)
	}
}

func TestQuotaAwareHTTPClientExplicitProxyWinsOverEnv(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")

	cli, err := quotaAwareHTTPClient("http://residential.gmproxys.com:823", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := clientProxyFn(t, cli)(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.deepseek.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if u == nil || u.Host != "residential.gmproxys.com:823" {
		t.Fatalf("explicit profile proxy must win over env: got %v", u)
	}
}

func TestQuotaAwareHTTPClientExplicitProxyValidationKept(t *testing.T) {
	clearProxyEnv(t)
	for _, bad := range []string{"proxy.invalid", "ftp://proxy.invalid:80"} {
		if _, err := quotaAwareHTTPClient(bad, "", ""); err == nil {
			t.Errorf("explicit proxy %q: expected validation error, got nil", bad)
		}
	}
}

// Proxy validation errors from NewProvider / quotaAwareHTTPClient are returned
// to callers and logged: they must never quote the proxy address, its scheme,
// or url.Parse's raw error (which quotes the input), since the proxy URL may
// carry credentials.
func TestQuotaAwareHTTPClientProxyErrorsOmitAddress(t *testing.T) {
	cases := []string{
		"http://user:pw-secret@",                // missing host
		"user:pw-secret@proxy.example:3128",     // missing scheme, url.Parse reads scheme "user"
		"pw-secret:pass@proxy.example:3128",     // missing scheme, url.Parse reads scheme "pw-secret"
		"http://user:pw-secret@bad host:3128",   // url.Parse error quotes raw URL
		"ftp://user:pw-secret@proxy.example:21", // unsupported scheme
		"//user:pw-secret@proxy.example:3128",   // missing scheme
	}
	for _, raw := range cases {
		_, err := quotaAwareHTTPClient(raw, "", "")
		if err == nil {
			t.Errorf("quotaAwareHTTPClient(%q) expected error, got nil", raw)
			continue
		}
		if strings.Contains(err.Error(), "pw-secret") || strings.Contains(err.Error(), "user") || strings.Contains(err.Error(), "proxy.example") {
			t.Errorf("quotaAwareHTTPClient(%q) error leaks proxy address: %v", raw, err)
		}

		cfg := Config{Format: llm.FormatOpenAI, APIKey: "sk-test", Model: "gpt-4o", Proxy: raw}
		_, err = cfg.NewProvider()
		if err == nil {
			t.Errorf("NewProvider(%q) expected error, got nil", raw)
			continue
		}
		if strings.Contains(err.Error(), "pw-secret") || strings.Contains(err.Error(), "user") || strings.Contains(err.Error(), "proxy.example") {
			t.Errorf("NewProvider(%q) error leaks proxy address: %v", raw, err)
		}
	}
}

func TestQuotaAwareHTTPClientAcceptsValidProxy(t *testing.T) {
	for _, raw := range []string{
		"",
		"   ",
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://user:pass@10.0.0.1:1080",
	} {
		if _, err := quotaAwareHTTPClient(raw, "", ""); err != nil {
			t.Fatalf("quotaAwareHTTPClient(%q) unexpected error: %v", raw, err)
		}
	}
}
