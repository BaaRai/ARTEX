package notify

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/netproxy"
)

func TestNotifyTransportIgnoresEnvironmentProxyAndUsesGlobalProxy(t *testing.T) {
	t.Cleanup(func() { netproxy.SetGlobal("") })
	t.Setenv("HTTP_PROXY", "http://env-proxy.invalid:3128")
	t.Setenv("HTTPS_PROXY", "http://env-proxy.invalid:3128")
	netproxy.SetGlobal("")
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if u, err := notifyTransport.Proxy(req); err != nil || u != nil {
		t.Fatalf("notify transport picked up an environment proxy: %v, %v", u, err)
	}
	netproxy.SetGlobal("http://127.0.0.1:8888")
	u, err := notifyTransport.Proxy(req)
	if err != nil || u == nil || u.String() != "http://127.0.0.1:8888" {
		t.Fatalf("notify transport proxy = %v, %v; want global proxy", u, err)
	}
}
