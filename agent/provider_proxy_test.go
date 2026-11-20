package agent

import (
	"net/http"
	"net/url"
	"testing"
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
	tr, ok := rt.base.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected base transport type %T", rt.base)
	}
	return tr.Proxy
}

func TestQuotaAwareHTTPClientEmptyProxyUsesEnv(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")

	cli, err := quotaAwareHTTPClient("", "", "", "")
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

	cli, err := quotaAwareHTTPClient("", "", "", "")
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

	cli, err := quotaAwareHTTPClient("", "", "", "")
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

	cli, err := quotaAwareHTTPClient("http://residential.gmproxys.com:823", "", "", "")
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
		if _, err := quotaAwareHTTPClient(bad, "", "", ""); err == nil {
			t.Errorf("explicit proxy %q: expected validation error, got nil", bad)
		}
	}
}
