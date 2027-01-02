package notify

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTelegramEndpointPreservesProxyPrefix(t *testing.T) {
	const token = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	cases := []struct {
		name string
		base string
		want string
	}{
		{"double slash", "https://proxy.example.com/tenant//tg/", "https://proxy.example.com/tenant//tg/bot" + token + "/sendMessage"},
		{"encoded slash", "https://proxy.example.com/tenant%2F1//tg///", "https://proxy.example.com/tenant%2F1//tg/bot" + token + "/sendMessage"},
		{"brackets", "https://proxy.example.com/tenant[1]", "https://proxy.example.com/tenant[1]/bot" + token + "/sendMessage"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := telegramEndpoint(map[string]any{"base_url": tc.base, "bot_token": token})
			if err != nil {
				t.Fatalf("telegramEndpoint(%q) error: %v", tc.base, err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTelegramClientRejectsHTTPSDowngradeRedirect(t *testing.T) {
	orig, _ := url.Parse("https://api.telegram.org/bot123456:secret/sendMessage")
	downgraded, _ := url.Parse("http://api.telegram.org/bot123456:secret/sendMessage")
	err := sameOriginClient.CheckRedirect(&http.Request{URL: downgraded}, []*http.Request{{URL: orig}})
	if err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("expected same-host HTTPS->HTTP downgrade to be rejected, got: %v", err)
	}
	same, _ := url.Parse("https://api.telegram.org:443/bot123456:secret/sendMessage")
	if err := sameOriginClient.CheckRedirect(&http.Request{URL: same}, []*http.Request{{URL: orig}}); err != nil {
		t.Fatalf("expected same-origin redirect to be allowed, got: %v", err)
	}
}
