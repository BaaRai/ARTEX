package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTelegramValidateBaseURL(t *testing.T) {
	c := telegramChannel{}
	rejected := []string{
		"https://s3cr3tuser:s3cr3tpass@proxy.example.com",
		"https://s3cr3ttok@proxy.example.com",
		"https://:443",
		"https://proxy.example.com:",
		"https://proxy.example.com:0",
		"https://proxy.example.com:65536",
		"https://proxy.example.com/?k=v",
		"https://proxy.example.com/#frag",
		"https://proxy.example.com/#",
		"http://proxy.example.com",
		"ftp://proxy.example.com",
	}
	for _, base := range rejected {
		cfg := map[string]any{"bot_token": "123456:ABC-DEF", "chat_id": "1", "base_url": base}
		err := c.Validate(cfg)
		if err == nil {
			t.Errorf("Validate accepted base_url %q, want error", base)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3tpass") || strings.Contains(err.Error(), "s3cr3tuser") || strings.Contains(err.Error(), "s3cr3ttok") || strings.Contains(err.Error(), "123456:ABC-DEF") {
			t.Errorf("Validate error for %q leaked credential: %v", base, err)
		}
	}

	accepted := []string{
		"",
		"https://api.telegram.org",
		"https://proxy.example.com/tg-prefix/",
		"http://localhost:8081",
		"http://127.0.0.1:8081",
		"http://[::1]:8081",
	}
	for _, base := range accepted {
		cfg := map[string]any{"bot_token": "123456:ABC-DEF", "chat_id": "1", "base_url": base}
		if err := c.Validate(cfg); err != nil {
			t.Errorf("Validate rejected valid base_url %q: %v", base, err)
		}
	}
}

func TestTelegramSendRejectsUnsafeBaseURLBeforeDial(t *testing.T) {
	var hit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := map[string]any{
		"bot_token": "123456:ABC-DEF_xyz",
		"chat_id":   "1",
		"base_url":  srv.URL + "/?leak=1",
	}
	_, err := (telegramChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("Send accepted base_url with query delimiter, want error")
	}
	if hit.Load() {
		t.Fatal("Send dialed server despite invalid base_url")
	}
	if strings.Contains(err.Error(), "123456:ABC-DEF_xyz") || strings.Contains(err.Error(), "leak=1") {
		t.Fatalf("error leaked secret/query: %v", err)
	}
}

func TestTelegramEndpointJoinPath(t *testing.T) {
	got, err := telegramEndpoint(map[string]any{
		"base_url":  "https://proxy.example.com/tg/",
		"bot_token": "123456:ABC-DEF_xyz",
	})
	if err != nil {
		t.Fatalf("telegramEndpoint: %v", err)
	}
	want := "https://proxy.example.com/tg/bot123456:ABC-DEF_xyz/sendMessage"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	got, err = telegramEndpoint(map[string]any{
		"base_url":  "https://proxy.example.com/?k=v#frag",
		"bot_token": "123456:ABC-DEF_xyz",
	})
	if err != nil {
		t.Fatalf("telegramEndpoint backstop: %v", err)
	}
	want = "https://proxy.example.com/bot123456:ABC-DEF_xyz/sendMessage"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTelegramEndpointRejectsMalformedToken(t *testing.T) {
	for _, tok := range []string{"123:bad%", "123:abc/../../other", "123:abc?x=1", "123:abc#frag"} {
		_, err := telegramEndpoint(map[string]any{
			"base_url":  "https://proxy.example.com/tg/",
			"bot_token": tok,
		})
		if err == nil {
			t.Errorf("telegramEndpoint accepted malformed token %q, want error", tok)
			continue
		}
		if strings.Contains(err.Error(), tok) {
			t.Errorf("telegramEndpoint error leaked token %q: %v", tok, err)
		}
	}
}
