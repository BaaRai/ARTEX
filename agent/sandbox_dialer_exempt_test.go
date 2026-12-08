package agent

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestRecordingProxyExemptAddr(t *testing.T) {
	cases := []struct {
		name  string
		proxy string
		ca    string
		want  string
	}{
		{"recorder", "http://127.0.0.1:8788", "/data/traffic/_ca/mitmproxy-ca-cert.pem", "127.0.0.1:8788"},
		{"recorder default port", "http://127.0.0.1", "/ca.pem", "127.0.0.1:80"},
		{"no ca is not the recorder", "http://127.0.0.1:8788", "", ""},
		{"non-loopback proxy stays checked", "http://10.0.0.5:8788", "/ca.pem", ""},
		{"credentials disqualify", "http://user:pass@127.0.0.1:8788", "/ca.pem", ""},
		{"empty proxy", "", "/ca.pem", ""},
	}
	for _, c := range cases {
		if got := RecordingProxyExemptAddr(c.proxy, c.ca); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestSandboxScopeDialerExemptsRecordingProxyOnly(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dialed []string
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, nil
	}
	dial := sandboxScopeDialContextDynamic("WebFetch", func(context.Context) *sandbox.EgressPolicy { return pol }, base, "127.0.0.1:8788")

	if _, err := dial(context.Background(), "tcp", "127.0.0.1:8788"); err != nil {
		t.Fatalf("exempt recorder dial blocked: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:8788" {
		t.Fatalf("exempt dial should reach the base dialer once with the original addr, got %v", dialed)
	}

	if _, err := dial(context.Background(), "tcp", "127.0.0.1:9999"); err == nil || !strings.Contains(err.Error(), "not in task scope") {
		t.Fatalf("non-exempt loopback dial must stay blocked, got err=%v", err)
	}
	if len(dialed) != 1 {
		t.Fatalf("blocked dial must not reach the base dialer, got %v", dialed)
	}
}
