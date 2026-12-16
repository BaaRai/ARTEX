package traffic

import (
	"context"
	"net"
	"testing"
)

func TestPinUpstreamForTaskAttributesPinnedRoute(t *testing.T) {
	tr := &Traffic{}
	tr.pinLegOnce.Do(func() { tr.pinLegAddr = "127.0.0.1:1" })
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43189}
	tr.conns.Store(connKey(local.String()), "connection-id")

	release, err := tr.PinUpstreamForTask(context.Background(), local, "42",
		func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	raw, ok := tr.pinned.Load(connKey(local.String()))
	if !ok {
		t.Fatal("pinned route was not registered")
	}
	if got := raw.(*upstreamRoute).taskID; got != "42" {
		t.Fatalf("pinned route task id = %q, want 42", got)
	}
}
