package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestSlotUndersubscribeWarning(t *testing.T) {
	for _, tc := range []struct {
		name               string
		maxInFlight, slots int
		wantWarn           bool
	}{
		{"cap exceeds slots", 4, 2, true},
		{"cap equals slots", 2, 2, false},
		{"cap below slots", 2, 5, false},
		{"unknown slots", 4, 0, false},
		{"no cap", 0, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := slotUndersubscribeWarning(tc.maxInFlight, tc.slots)
			if (got != "") != tc.wantWarn {
				t.Fatalf("slotUndersubscribeWarning(%d,%d) = %q, wantWarn=%v", tc.maxInFlight, tc.slots, got, tc.wantWarn)
			}
			if tc.wantWarn && !strings.Contains(got, "--parallel") {
				t.Fatalf("warning should suggest raising server slots: %q", got)
			}
		})
	}
}

func TestPropsURLFor(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://host.docker.internal:8080/v1", "http://host.docker.internal:8080/props"},
		{"http://host.docker.internal:8080/v1/chat/completions", "http://host.docker.internal:8080/props"},
		{"http://127.0.0.1:11434/v1/", "http://127.0.0.1:11434/props"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/props"},
		{"", ""},
	} {
		if got := propsURLFor(tc.in); got != tc.want {
			t.Fatalf("propsURLFor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestProbeModelSlots drives the real guarded transport against a fake
// llama-server /props, reusing the SSRF-test dial harness.
func TestProbeModelSlots(t *testing.T) {
	t.Run("reads total_slots", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/props" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"total_slots":2,"chat_template":"x"}`))
		}))
		t.Cleanup(srv.Close)

		s := &Server{}
		s.modelDialContext = dialTestServerForHosts(
			map[string]string{"127.0.0.1:11434": srv.Listener.Addr().String()},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		)
		got, ok := s.probeModelSlots(context.Background(), agent.Config{Format: agent.FormatOllama, BaseURL: ""})
		if !ok || got != 2 {
			t.Fatalf("probeModelSlots = %d,%v; want 2,true", got, ok)
		}
	})

	t.Run("server without /props is silent", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)

		s := &Server{}
		s.modelDialContext = dialTestServerForHosts(
			map[string]string{"127.0.0.1:11434": srv.Listener.Addr().String()},
			(&net.Dialer{Control: newModelURLGuard(s).blockDial}).DialContext,
		)
		if got, ok := s.probeModelSlots(context.Background(), agent.Config{Format: agent.FormatOllama, BaseURL: ""}); ok {
			t.Fatalf("probeModelSlots = %d,%v; want 0,false for a server without /props", got, ok)
		}
	})
}
