// Package torctl rotates Tor circuits through the Tor control port.
//
// Tor only builds a new circuit when asked: consecutive SOCKS connections can
// exit through the same relay (verified empirically — three back-to-back
// requests through tor:9050 all returned the same exit IP). NEWNYM is the
// control-port command that closes every existing circuit, so the next
// connection is guaranteed to walk a fresh path.
//
// The protocol slice used here is tiny: authenticate with the cookie Tor
// writes to its runtime directory, send SIGNAL NEWNYM, and wait for the
// BOOTSTRAP PROGRESS=100 event that marks the rebuild done. Everything else
// (circuit pinning, stream isolation, multiple hops) is out of scope.
package torctl

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCookiePath is where docker-compose.override.yml mounts the tor
	// container's runtime directory (CookieAuthFile) into the artex container.
	DefaultCookiePath = "/run/tor-control/control.authcookie"
	// DefaultControlPort is the conventional tor control port; the manager
	// derives the control address from the global proxy host and this port
	// unless ARTEX_TOR_CONTROL overrides the whole address.
	DefaultControlPort = "9051"
	defaultDialTimeout = 5 * time.Second
	// defaultTimeout bounds one full rotation (auth + NEWNYM + bootstrap wait).
	defaultTimeout = 20 * time.Second
	// defaultMinInterval is the smallest gap between two rotations. Tor itself
	// has no hard NEWNYM rate limit, but rebuilding circuits constantly wastes
	// directory consensus bandwidth and barely changes the exit IP quality.
	defaultMinInterval = 2 * time.Second
	// bootstrapGrace is how long Rotate keeps waiting for the BOOTSTRAP 100
	// event after NEWNYM was accepted. When tor rebuilds lazily (no pending
	// SOCKS connection) the event may not arrive; the rotation is still sound
	// because NEWNYM closed every old circuit.
	bootstrapGrace = 6 * time.Second
)

// Rotator asks a tor control port for new circuits. Build one with New; the
// zero value works with all defaults but has no environment overrides.
type Rotator struct {
	// CookiePath is the control-port cookie file. Empty falls back to
	// DefaultCookiePath. A file that cannot be read makes Rotate fail with a
	// clear error instead of silently trying null auth (tor usually runs with
	// CookieAuthentication 1 only).
	CookiePath string
	// MinInterval throttles rotations; zero means defaultMinInterval.
	MinInterval time.Duration
	// Timeout bounds one rotation; zero means defaultTimeout.
	Timeout time.Duration

	mu   sync.Mutex
	last time.Time
}

// New builds a Rotator from the environment: ARTEX_TOR_CONTROL_COOKIE
// overrides the cookie path, ARTEX_TOR_ROTATE_INTERVAL overrides the minimum
// gap between rotations (Go duration syntax, or a bare number of seconds).
func New() *Rotator {
	r := &Rotator{
		CookiePath:  os.Getenv("ARTEX_TOR_CONTROL_COOKIE"),
		MinInterval: defaultMinInterval,
		Timeout:     defaultTimeout,
	}
	if r.CookiePath == "" {
		r.CookiePath = DefaultCookiePath
	}
	if v := os.Getenv("ARTEX_TOR_ROTATE_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			r.MinInterval = d
		} else if d, err := time.ParseDuration(v + "s"); err == nil {
			r.MinInterval = d
		}
	}
	return r
}

// Rotate opens a control connection to addr (host:port), authenticates with
// the cookie, sends NEWNYM and waits for tor to finish rebuilding circuits.
//
// NEWNYM answering 250 already guarantees the old circuits are gone; the
// bootstrap wait only makes the new circuit ready before the caller's next
// request. When the wait ends without the 100% event the rotation is still
// returned as successful — tor builds the circuit lazily on the next SOCKS
// connection.
func (r *Rotator) Rotate(ctx context.Context, addr string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.waitSlot(ctx); err != nil {
		return err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialTimeout := defaultDialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < dialTimeout {
			dialTimeout = remaining
		}
	}
	raw, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return fmt.Errorf("tor control dial %s: %w", addr, err)
	}
	c := &ctlConn{Conn: raw, r: bufio.NewReader(raw)}
	defer c.Close()

	cookie, err := os.ReadFile(r.cookiePathOrDefault())
	if err != nil {
		return fmt.Errorf("read tor control cookie: %w", err)
	}
	// The control protocol wants the cookie file's bytes hex-encoded, not the
	// raw binary (sending raw bytes fails with 551 "Invalid hexadecimal
	// encoding"). No TrimSpace here: the file is exactly 32 binary bytes and a
	// trailing 0x0a would be a legitimate cookie byte.
	if err := c.authenticate(ctx, hex.EncodeToString(cookie)); err != nil {
		return err
	}
	// The spec form is "SIGNAL NEWNYM". Bare "NEWNYM" answers
	// 510 Unrecognized command on the tor 0.4.8.x build the tor container
	// runs (verified against dperson/torproxy: SIGNAL NEWNYM answers 250).
	if err := c.send("SIGNAL NEWNYM"); err != nil {
		return err
	}
	reply, err := c.readReply(ctx)
	if err != nil {
		return fmt.Errorf("tor control NEWNYM: %w", err)
	}
	if !strings.HasPrefix(reply, "250") {
		return fmt.Errorf("tor control NEWNYM: %s", reply)
	}
	// 250 on NEWNYM is the guarantee; the bootstrap wait is best-effort.
	c.waitForBootstrap(ctx)
	return nil
}

// BootstrapComplete reports whether tor finished bootstrapping, by reading
// status/bootstrap-phase on the control port. It authenticates with the same
// cookie Rotate uses. The Docker healthcheck (cmd/tor-healthcheck) turns the
// boolean into an exit code — stronger than checking that the SOCKS port is
// open, which passes the moment tor binds 9050, long before circuits exist.
func (r *Rotator) BootstrapComplete(ctx context.Context, addr string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	raw, err := net.DialTimeout("tcp", addr, defaultDialTimeout)
	if err != nil {
		return false, fmt.Errorf("tor control dial %s: %w", addr, err)
	}
	c := &ctlConn{Conn: raw, r: bufio.NewReader(raw)}
	defer c.Close()

	cookie, err := os.ReadFile(r.cookiePathOrDefault())
	if err != nil {
		return false, fmt.Errorf("read tor control cookie: %w", err)
	}
	if err := c.authenticate(ctx, hex.EncodeToString(cookie)); err != nil {
		return false, err
	}
	// tor answers with a single status line; the phase text varies between
	// builds ("BOOTSTRAP PHASE FINAL; PROGRESS=100; ..." vs the shorter
	// "NOTICE BOOTSTRAP PROGRESS=100 TAG=done ..." seen on dperson/torproxy),
	// so only the PROGRESS=<n> field is parsed.
	c.send("GETINFO status/bootstrap-phase")
	reply, err := c.readReply(ctx)
	if err != nil {
		return false, fmt.Errorf("tor control GETINFO status/bootstrap-phase: %w", err)
	}
	if !strings.HasPrefix(reply, "250") {
		return false, fmt.Errorf("tor control GETINFO status/bootstrap-phase: %s", reply)
	}
	progress, ok := bootstrapProgress(reply)
	if !ok {
		return false, fmt.Errorf("tor control bootstrap-phase: no PROGRESS field in %q", reply)
	}
	return progress >= 100, nil
}

// bootstrapProgress extracts the PROGRESS=<n> field from a bootstrap-phase
// status line ("250-status/bootstrap-phase=... PROGRESS=100 TAG=done ...").
func bootstrapProgress(reply string) (int, bool) {
	const key = "PROGRESS="
	i := strings.Index(reply, key)
	if i < 0 {
		return 0, false
	}
	rest := reply[i+len(key):]
	// The field ends at a space or semicolon depending on the tor build.
	if j := strings.IndexAny(rest, "; "); j >= 0 {
		rest = rest[:j]
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return n, true
}

func (r *Rotator) waitSlot(ctx context.Context) error {
	r.mu.Lock()
	wait := r.minIntervalOrDefault() - time.Since(r.last)
	r.last = time.Now()
	r.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *Rotator) cookiePathOrDefault() string {
	if r.CookiePath != "" {
		return r.CookiePath
	}
	return DefaultCookiePath
}

func (r *Rotator) minIntervalOrDefault() time.Duration {
	if r.MinInterval > 0 {
		return r.MinInterval
	}
	return defaultMinInterval
}

// ctlConn is one control-port connection: a single buffered reader serves the
// auth reply, the NEWNYM reply and the event stream, so nothing queued ahead
// of the line we care about is lost.
type ctlConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *ctlConn) authenticate(ctx context.Context, cookie string) error {
	if err := c.send("AUTHENTICATE " + cookie); err != nil {
		return err
	}
	reply, err := c.readReply(ctx)
	if err != nil {
		return fmt.Errorf("tor control auth: %w", err)
	}
	if !strings.HasPrefix(reply, "250") {
		return fmt.Errorf("tor control auth: %s", reply)
	}
	return nil
}

func (c *ctlConn) send(cmd string) error {
	_, err := c.Write([]byte(cmd + "\r\n"))
	return err
}

// readReply reads one status line, honouring the ctx deadline.
func (c *ctlConn) readReply(ctx context.Context) (string, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.SetReadDeadline(deadline); err != nil {
			return "", err
		}
	}
	line, err := c.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// waitForBootstrap consumes control events until BOOTSTRAP PROGRESS=100, the
// ctx deadline or bootstrapGrace — whichever comes first. Other events (BW,
// ADDR, STREAM, ...) are ignored.
func (c *ctlConn) waitForBootstrap(ctx context.Context) {
	deadline := time.Now().Add(bootstrapGrace)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetReadDeadline(deadline)
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "+BOOTSTRAP PROGRESS=100") {
			return
		}
	}
}
