package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// SetCaptureUpstreamProxy routes a capture direct leg's policy-pinned target
// connections through the panel's configured global proxy. Policy.Check still
// resolves, approves and pins the target before this dialer sees its address.
// An empty value restores an ordinary direct dial; a bad or unavailable proxy
// fails closed and never falls back to direct target access.
func SetCaptureUpstreamProxy(policy *EgressPolicy, raw string) error {
	return SetCaptureUpstreamProxyTLS(policy, raw, false)
}

// SetCaptureUpstreamProxyTLS additionally controls verification of an HTTPS
// proxy's own certificate. The insecure option is an explicit operator opt-out
// for private proxy CAs; tunneled target TLS is independent and unaffected.
func SetCaptureUpstreamProxyTLS(policy *EgressPolicy, raw string, insecureProxyTLS bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		policy.Dialer = nil
		return nil
	}
	u, err := parseCaptureUpstreamProxy(raw)
	if err != nil {
		return err
	}
	policy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialCaptureUpstreamProxy(ctx, u, network, addr, insecureProxyTLS)
	}
	return nil
}

// parseCaptureUpstreamProxy validates the same global-proxy grammar accepted by
// Manager.SetGlobalProxy. Path, query and fragment are accepted and ignored
// during forwarding, as they are for existing global traffic. It never quotes
// raw in an error: the URL may contain credentials.
func parseCaptureUpstreamProxy(raw string) (*url.URL, error) {
	if len(raw) > 4096 || strings.ContainsAny(raw, "\x00\r\n") {
		return nil, errors.New("capture upstream proxy address is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("capture upstream proxy address is not a valid URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, errors.New("capture upstream proxy must use http, https, or socks5")
	}
	if u.Host == "" || u.Hostname() == "" || u.Opaque != "" || u.User != nil && !validCaptureProxyUserinfo(u.User) {
		return nil, errors.New("capture upstream proxy address must include a scheme and host with optional credentials")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return u, nil
}

func validCaptureProxyUserinfo(user *url.Userinfo) bool {
	// Environment values and the proxy handshake cannot carry raw controls.
	name := user.Username()
	password, _ := user.Password()
	return !strings.ContainsAny(name+password, "\x00\r\n")
}

const captureUpstreamSetupTimeout = 15 * time.Second

func dialCaptureUpstreamProxy(ctx context.Context, u *url.URL, network, addr string, insecureProxyTLS bool) (net.Conn, error) {
	return dialCaptureUpstreamProxyBound(ctx, u, network, addr, insecureProxyTLS, captureUpstreamSetupTimeout)
}

func dialCaptureUpstreamProxyBound(ctx context.Context, u *url.URL, network, addr string, insecureProxyTLS bool, setupTimeout time.Duration) (net.Conn, error) {
	// One bound covers TCP connection and every proxy negotiation, not merely
	// the final CONNECT response. Caller cancellation/deadlines still win.
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	if u.Scheme == "socks5" {
		var auth *xproxy.Auth
		if u.User != nil {
			password, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: password}
		}
		dialer, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return nil, errors.New("capture upstream proxy: invalid SOCKS5 configuration")
		}
		conn, err := dialer.(xproxy.ContextDialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, captureUpstreamError(ctx, err, "cannot connect")
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, captureUpstreamError(ctx, err, "cannot connect")
	}
	// Cancellation must interrupt TLS and CONNECT too, not only the TCP dial.
	// Keep the fixed deadline as an independent bound for an uncancelled call.
	rawConn := conn
	defer context.AfterFunc(ctx, func() { _ = rawConn.Close() })()
	if u.Scheme == "https" {
		tlsConfig := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if insecureProxyTLS {
			tlsConfig.InsecureSkipVerify = true // explicit private-proxy-CA opt-in only
		}
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, captureUpstreamError(ctx, err, "TLS handshake failed")
		}
		conn = tlsConn
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		password, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, captureUpstreamError(ctx, err, "CONNECT failed")
	}
	// Do not read application bytes into a discarded buffer before returning.
	br := bufio.NewReaderSize(oneByteConnReader{conn}, 1)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, captureUpstreamError(ctx, err, "CONNECT failed")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("capture upstream proxy: CONNECT refused with status %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	// oneByteConnReader bounds only header parsing. Do not retain it in the
	// tunnel: with no buffered payload, reads must go directly to conn.
	if br.Buffered() == 0 {
		return conn, nil
	}
	// A parser change could leave payload in br. Preserve those bytes, then
	// continue directly from conn rather than through oneByteConnReader.
	buffered := make([]byte, br.Buffered())
	if _, err := io.ReadFull(br, buffered); err != nil {
		_ = conn.Close()
		return nil, captureUpstreamError(ctx, err, "CONNECT failed")
	}
	return &bufferedConn{Conn: conn, r: bufio.NewReader(io.MultiReader(bytes.NewReader(buffered), conn))}, nil
}

func captureUpstreamError(ctx context.Context, cause error, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(cause, os.ErrDeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("capture upstream proxy: " + message)
}

type oneByteConnReader struct{ conn net.Conn }

func (r oneByteConnReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.conn.Read(p)
}
