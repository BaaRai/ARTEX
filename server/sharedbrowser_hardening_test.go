package server

import (
	"slices"
	"strings"
	"testing"
)

func TestSharedBrowserProxyHardeningFlags(t *testing.T) {
	args := sharedBrowserArgs("/tmp/profile", "http://user:pass@proxy.example:8888", "", "linux", false)
	want := []string{
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--dns-prefetch-disable",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--proxy-server=http://user:pass@proxy.example:8888",
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE proxy.example",
	}
	for _, w := range want {
		if !slices.Contains(args, w) {
			t.Errorf("args missing %q: %v", w, args)
		}
	}
	// Without a proxy, no host-resolver restriction is applied.
	direct := sharedBrowserArgs("/tmp/profile", "", "", "linux", false)
	for _, a := range direct {
		if strings.HasPrefix(a, "--host-resolver-rules=") || strings.HasPrefix(a, "--proxy-server=") {
			t.Errorf("direct args unexpectedly contain %q", a)
		}
	}
	// An IP-literal proxy needs no EXCLUDE rule.
	ipArgs := sharedBrowserArgs("/tmp/profile", "http://127.0.0.1:8888", "", "linux", false)
	if !slices.Contains(ipArgs, "--host-resolver-rules=MAP * ~NOTFOUND") {
		t.Errorf("IP proxy args missing host-resolver rules: %v", ipArgs)
	}
}
