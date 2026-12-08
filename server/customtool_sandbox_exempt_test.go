package server

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxHTTPTransportExemptsRecordingProxy verifies that, in sandbox
// mode, an http tool call may dial the built-in recording proxy's exact
// host:port while every other address stays policy-checked — the same
// exemption WebFetch applies (agent.RecordingProxyExemptAddr).
func TestSandboxHTTPTransportExemptsRecordingProxy(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dialed []string
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, nil
	}
	tr := &http.Transport{DialContext: base}
	wrapped := sandboxHTTPTransport(tr, func(context.Context) *sandbox.EgressPolicy { return pol }, nil, "127.0.0.1:8788")

	if _, err := wrapped.DialContext(context.Background(), "tcp", "127.0.0.1:8788"); err != nil {
		t.Fatalf("exempt recorder dial blocked: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:8788" {
		t.Fatalf("exempt dial should reach the base dialer once with the original addr, got %v", dialed)
	}

	if _, err := wrapped.DialContext(context.Background(), "tcp", "10.0.0.5:8788"); err == nil || !strings.Contains(err.Error(), "not in task scope") {
		t.Fatalf("non-exempt dial must stay blocked, got err=%v", err)
	}
	if len(dialed) != 1 {
		t.Fatalf("blocked dial must not reach the base dialer, got %v", dialed)
	}
}
