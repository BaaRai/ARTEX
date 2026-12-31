package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/vpn"
)

const token = "0123456789abcdef0123456789abcdef-token"

func TestRunRefusesBadToken(t *testing.T) {
	for _, bad := range []string{"", "short-secret", token + " x"} {
		t.Setenv(vpnapi.EnvToken, bad)
		for _, args := range [][]string{nil, {"healthcheck"}} {
			err := run(args)
			if err == nil || !strings.Contains(err.Error(), vpnapi.EnvToken) {
				t.Errorf("token %q: %v", bad, err)
			} else if bad != "" && strings.Contains(err.Error(), bad) {
				t.Errorf("the error holds the token: %v", err)
			}
		}
	}
}

func TestRunRefusesUnknownArguments(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, token)
	if err := run([]string{"other"}); err == nil {
		t.Error("unknown argument was accepted")
	}
}

func TestHealthcheck(t *testing.T) {
	server := httptest.NewServer(vpn.ControlHandler(token, vpn.NewManager(vpn.NewTunnel)))
	defer server.Close()
	t.Setenv(vpnapi.EnvToken, token)
	t.Setenv(envControlListen, server.Listener.Addr().String())
	if err := run([]string{"healthcheck"}); err != nil {
		t.Errorf("healthy service: %v", err)
	}
	t.Setenv(vpnapi.EnvToken, token+"-other")
	if err := run([]string{"healthcheck"}); err == nil {
		t.Error("a refused token counts as healthy")
	}
	server.Close()
	if err := run([]string{"healthcheck"}); err == nil {
		t.Error("a stopped service counts as healthy")
	}
}

func TestLocalURL(t *testing.T) {
	for listen, want := range map[string]string{
		":8790":          "http://127.0.0.1:8790",
		"0.0.0.0:1":      "http://127.0.0.1:1",
		"[::]:2":         "http://[::1]:2",
		"172.18.0.3:3":   "http://172.18.0.3:3",
		"localhost:4000": "http://localhost:4000",
	} {
		if got, err := localURL(listen); err != nil || got != want {
			t.Errorf("localURL(%q) = %q, %v", listen, got, err)
		}
	}
	if _, err := localURL("8790"); err == nil {
		t.Error("an address without a port was accepted")
	}
}

func TestControlServerHasTimeouts(t *testing.T) {
	s := newControlServer(http.NotFoundHandler())
	for name, d := range map[string]time.Duration{
		"header": s.ReadHeaderTimeout, "read": s.ReadTimeout, "write": s.WriteTimeout, "idle": s.IdleTimeout,
	} {
		if d <= 0 {
			t.Errorf("no %s timeout", name)
		}
	}
}
