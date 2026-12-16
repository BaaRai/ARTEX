// Command tor-healthcheck is the Docker healthcheck for the tor service.
//
// It exits 0 only when the local tor reports bootstrap progress 100 on its
// control port. That is a stronger signal than the previous "nc -z 127.0.0.1
// 9050" check, which passes the moment tor binds the SOCKS port — minutes
// before any circuit exists — and stays green while tor is stuck fetching
// descriptors or failing to reach bridges.
//
// Environment:
//
//	TOR_HEALTH_ADDR    control port address (default 127.0.0.1:9051)
//	TOR_HEALTH_COOKIE  cookie file path (default /etc/tor/run/control.authcookie,
//	                   the CookieAuthFile dperson/torproxy writes)
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/Autumn-27/artex/torctl"
)

func main() {
	addr := os.Getenv("TOR_HEALTH_ADDR")
	if addr == "" {
		addr = "127.0.0.1:" + torctl.DefaultControlPort
	}
	cookie := os.Getenv("TOR_HEALTH_COOKIE")
	if cookie == "" {
		cookie = "/etc/tor/run/control.authcookie"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok, err := (&torctl.Rotator{CookiePath: cookie}).BootstrapComplete(ctx, addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tor-healthcheck:", err)
		os.Exit(1)
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "tor-healthcheck: bootstrap not complete yet")
		os.Exit(1)
	}
}
