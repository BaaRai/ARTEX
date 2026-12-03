package notify

import (
	"net/http"
	"testing"
	"time"
)

// The chat bridge client must not use the environment proxy: the dial guard
// would then see the proxy address instead of the target.
func TestNewGuardedClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
	c := NewGuardedClient(7 * time.Second)
	if c.Timeout != 7*time.Second {
		t.Fatalf("timeout = %v", c.Timeout)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %#v, want an http.Transport without a proxy", c.Transport)
	}
	if tr.DialContext == nil {
		t.Fatal("the dial guard is missing")
	}
}
