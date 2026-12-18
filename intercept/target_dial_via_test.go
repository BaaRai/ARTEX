package intercept

import (
	"context"
	"net"
	"testing"
)

func TestDialSOCKS5ViaUsesOpenAfterGate(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("target.example", "203.0.113.7")
	g.pin("target.example", 443, "203.0.113.7")
	var opened string
	open := func(_ context.Context, network, addr string) (net.Conn, error) {
		opened = network + " " + addr
		client, server := net.Pipe()
		go server.Close()
		return client, nil
	}
	conn, err := g.ic.DialSOCKS5Via(g.ctx(), "tcp", "target.example:443", open)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if opened != "tcp 203.0.113.7:443" {
		t.Fatalf("open called with %q, want the pinned address", opened)
	}
}
