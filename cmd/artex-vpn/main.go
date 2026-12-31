// Command artex-vpn runs one VPN tunnel and serves it as SOCKS5, with a DNS
// relay and a control API. It is made to be alone in a container.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/vpn"
)

const (
	envSocksListen   = "ARTEX_VPN_SOCKS_LISTEN"
	envControlListen = "ARTEX_VPN_CONTROL_LISTEN"

	shutdownTimeout = 10 * time.Second
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatalf("[vpn] %v", err)
	}
}

func run(args []string) error {
	// No message may hold the token, so it is not trimmed or quoted anywhere.
	token := os.Getenv(vpnapi.EnvToken)
	if err := vpnapi.CheckToken(token); err != nil {
		return fmt.Errorf("%s: %w", vpnapi.EnvToken, err)
	}
	control := envOr(envControlListen, ":8790")
	switch {
	case len(args) == 0:
		return serve(token, envOr(envSocksListen, ":1080"), control)
	case len(args) == 1 && args[0] == "healthcheck":
		return healthcheck(token, control)
	}
	return errors.New("usage: artex-vpn [healthcheck]")
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// serve runs until a signal or until one of the servers fails.
func serve(token, socksAddr, controlAddr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Before anything listens: from here on only a tunnel can leave the container.
	if err := vpn.InstallFirewall(ctx); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	socks, err := net.Listen("tcp", socksAddr)
	if err != nil {
		return err
	}
	defer socks.Close()
	control, err := net.Listen("tcp", controlAddr)
	if err != nil {
		return err
	}
	defer control.Close()

	manager := vpn.NewManager(vpn.NewTunnel)
	server := newControlServer(vpn.ControlHandler(token, manager))
	failed := make(chan error, 2)
	go func() {
		if err := vpn.ServeSOCKS(ctx, socks, token, manager); err != nil {
			failed <- fmt.Errorf("socks: %w", err)
		}
	}()
	go func() {
		if err := server.Serve(control); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("control: %w", err)
		}
	}()
	log.Printf("[vpn] ready: socks5=%s control=%s", socks.Addr(), control.Addr())

	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	stop() // a second signal ends the process at once
	// Not derived from ctx, which has ended.
	closing, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if manager.Close(closing) != nil {
		log.Printf("[vpn] the tunnel was not removed in time")
	}
	_ = server.Shutdown(closing)
	return err
}

func newControlServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
}

// healthcheck asks the service in the same container for its status. It is
// healthy whether or not a VPN is connected.
func healthcheck(token, controlAddr string) error {
	url, err := localURL(controlAddr)
	if err != nil {
		return err
	}
	_, err = vpnapi.NewClient(url, token).Status(context.Background())
	return err
}

// localURL turns a listen address into a URL that reaches it from here.
func localURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("%s is not host:port", envControlListen)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if ip != nil && ip.To4() == nil {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, port), nil
}
