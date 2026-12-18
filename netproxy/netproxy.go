// Package netproxy is the single place ARTEX parses the operator-configured
// Global Proxy and routes outbound connections through it. It supports HTTP and
// HTTPS proxies (CONNECT tunnels, optional TLS verification settings) and
// SOCKS5/SOCKS5H proxies (remote DNS resolution).
//
// When the Global Proxy is empty, callers keep their previous direct behaviour.
// When it is set, an invalid value is reported as an error so callers fail
// closed instead of silently dialing targets directly.
package netproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// Environment variables that tune HTTPS proxy connections. The default keeps
// the historical behaviour (skip verification) for self-signed local proxies;
// setting VERIFY=1, or pointing CA at a PEM bundle, enables verification.
const (
	EnvProxyTLSVerify = "ARTEX_GLOBAL_PROXY_TLS_VERIFY"
	EnvProxyTLSCA     = "ARTEX_GLOBAL_PROXY_TLS_CA"
)

var (
	globalMu  sync.RWMutex
	globalRaw string
	globalURL *url.URL
	globalErr error
)

// SetGlobal stores the process-wide Global Proxy setting. An empty string
// clears it. Validation errors are kept and returned by GlobalURL/ProxyFunc so
// traffic fails closed rather than falling back to direct egress.
func SetGlobal(raw string) {
	raw = strings.TrimSpace(raw)
	var u *url.URL
	var err error
	if raw != "" {
		u, err = Parse(raw)
	}
	globalMu.Lock()
	globalRaw, globalURL, globalErr = raw, u, err
	globalMu.Unlock()
}

// Global returns the raw Global Proxy setting (empty when direct).
func Global() string {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return globalRaw
}

// HasGlobal reports whether a Global Proxy setting is configured (even if it
// may be invalid).
func HasGlobal() bool { return Global() != "" }

// GlobalURL returns the parsed Global Proxy, nil when none is configured, or an
// error when the stored value is invalid.
func GlobalURL() (*url.URL, error) {
	globalMu.RLock()
	defer globalMu.RUnlock()
	if globalRaw == "" {
		return nil, nil
	}
	if globalErr != nil {
		return nil, globalErr
	}
	u := *globalURL
	return &u, nil
}

// Parse validates and normalizes a proxy URL (http, https, socks5 or socks5h,
// optional user:pass). Errors never quote the address, which may carry a
// password. Missing ports receive the scheme default.
func Parse(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("proxy address is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("proxy address is not a valid URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	case "":
		return nil, errors.New("proxy address is missing a scheme (use http://, https://, socks5://, or socks5h://)")
	default:
		return nil, errors.New("unsupported proxy scheme (use http, https, socks5, or socks5h)")
	}
	if u.Host == "" {
		return nil, errors.New("proxy address is missing a host")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return u, nil
}

// Validate reports whether raw is a valid proxy URL.
func Validate(raw string) error {
	_, err := Parse(raw)
	return err
}

// EnvLLMPrivateEndpoints is an opt-in comma-separated allow-list of exact
// host:port model endpoints (matching ARTEX_LLM_PRIVATE_ENDPOINTS) that stay
// direct when the Global Proxy is set: a local or LAN model server is not
// reachable from remote proxy exits. Requests to any other host keep using the
// Global Proxy.
const EnvLLMPrivateEndpoints = "ARTEX_LLM_PRIVATE_ENDPOINTS"

func isLLMPrivateEndpoint(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	raw := strings.TrimSpace(os.Getenv(EnvLLMPrivateEndpoints))
	if raw == "" {
		return false
	}
	host := strings.ToLower(req.URL.Hostname())
	if host == "" {
		return false
	}
	port := req.URL.Port()
	if port == "" {
		switch strings.ToLower(req.URL.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	hp := net.JoinHostPort(host, port)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == hp {
			return true
		}
		if h, p, err := net.SplitHostPort(entry); err == nil && h == host && p == port {
			return true
		}
	}
	return false
}

// ProxyFunc is an http.Transport.Proxy function for the process-wide Global
// Proxy. It ignores *_PROXY environment variables and returns (nil, nil) only
// when no Global Proxy is configured; an invalid stored value returns an error
// so the request fails closed. Model endpoints allow-listed in
// ARTEX_LLM_PRIVATE_ENDPOINTS stay direct so a local/LAN model server remains
// reachable when the Global Proxy routes everything else through remote exits.
func ProxyFunc(req *http.Request) (*url.URL, error) {
	if isLLMPrivateEndpoint(req) {
		return nil, nil
	}
	return GlobalURL()
}

// EnvOrGlobalProxy prefers the process-wide Global Proxy and falls back to
// http.ProxyFromEnvironment when none is set, preserving the historical
// environment-proxy behaviour of clients that had no explicit Proxy.
func EnvOrGlobalProxy(req *http.Request) (*url.URL, error) {
	if Global() != "" {
		return GlobalURL()
	}
	return http.ProxyFromEnvironment(req)
}

// Transport clones base (http.DefaultTransport when nil) and sets its Proxy
// function. When keepEnvProxy is false, ProxyFunc (the Global Proxy or direct)
// is used and ambient *_PROXY variables are ignored.
func Transport(base *http.Transport, keepEnvProxy bool) *http.Transport {
	if base == nil {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	if keepEnvProxy {
		tr.Proxy = EnvOrGlobalProxy
	} else {
		tr.Proxy = ProxyFunc
	}
	return tr
}

// IsProxyAddress reports whether address (host:port, as handed to a dialer by
// net/http when dialing a proxy) names the current Global Proxy endpoint.
func IsProxyAddress(address string) bool {
	u, err := GlobalURL()
	if err != nil || u == nil {
		return false
	}
	return sameHostPort(address, u.Host)
}

func sameHostPort(a, b string) bool {
	ah, ap, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	bh, bp, err := net.SplitHostPort(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ah, bh) && ap == bp
}

// ProxyTLSConfig returns the TLS configuration used to verify an https://
// proxy. By default verification is skipped (historical behaviour); setting
// ARTEX_GLOBAL_PROXY_TLS_VERIFY=1 or ARTEX_GLOBAL_PROXY_TLS_CA=<pem> enables
// verification (with the optional CA added to the system pool).
func ProxyTLSConfig() (*tls.Config, error) {
	verify := truthy(os.Getenv(EnvProxyTLSVerify))
	caPath := strings.TrimSpace(os.Getenv(EnvProxyTLSCA))
	if caPath != "" {
		verify = true
	}
	if !verify {
		return &tls.Config{InsecureSkipVerify: true}, nil //nolint:gosec // historical default; opt in with ARTEX_GLOBAL_PROXY_TLS_VERIFY
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", EnvProxyTLSCA, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s contains no CA certificates", EnvProxyTLSCA)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// DialContext returns a dial function that connects to addr through the proxy
// URL raw. The target address is passed unchanged: an HTTP proxy receives
// CONNECT host:port, and a SOCKS5 proxy receives the hostname so DNS resolves
// at the proxy (remote DNS, as socks5h).
func DialContext(raw string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	u, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return Dialer(u), nil
}

// Dialer returns a dial function for one parsed proxy URL. It never returns
// nil: an unsupported scheme produces a dial function that fails closed.
func Dialer(u *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if u == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		return d.DialContext
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		return socks5Dialer(u)
	case "http", "https":
		tlsCfg, tlsErr := ProxyTLSConfig()
		return httpConnectDialer(u, tlsCfg, tlsErr)
	default:
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("global egress proxy: unsupported scheme")
		}
	}
}

func socks5Dialer(u *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var auth *xproxy.Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
	}
	// proxy.SOCKS5 resolves the target hostname at the proxy (SOCKS5 domain
	// address), matching socks5h semantics.
	d, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
	if err != nil {
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("global egress proxy: " + err.Error())
		}
	}
	cd, ok := d.(xproxy.ContextDialer)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ok {
			conn, derr := cd.DialContext(ctx, network, addr)
			if derr != nil {
				return nil, errors.New("global egress proxy: " + derr.Error())
			}
			return conn, nil
		}
		conn, derr := d.Dial(network, addr)
		if derr != nil {
			return nil, errors.New("global egress proxy: " + derr.Error())
		}
		return conn, nil
	}
}

func httpConnectDialer(u *url.URL, tlsCfg *tls.Config, tlsErr error) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if tlsErr != nil {
			return nil, fmt.Errorf("global egress proxy: %w", tlsErr)
		}
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, errors.New("global egress proxy: cannot connect")
		}
		rawConn := conn
		defer context.AfterFunc(ctx, func() { _ = rawConn.Close() })()
		if u.Scheme == "https" {
			cfg := tlsCfg.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = u.Hostname()
			}
			tc := tls.Client(conn, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, errors.New("global egress proxy: TLS handshake failed")
			}
			conn = tc
		}
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
		if u.User != nil {
			pass, _ := u.User.Password()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
		}
		if err := req.Write(conn); err != nil {
			conn.Close()
			return nil, errors.New("global egress proxy: CONNECT failed")
		}
		// Byte by byte up to the end of the header: nothing of the tunnel is
		// read ahead, so the connection can be handed over as it is.
		br := bufio.NewReaderSize(oneByteReader{conn}, 1)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			conn.Close()
			return nil, errors.New("global egress proxy: CONNECT failed")
		}
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, errors.New("global egress proxy: CONNECT refused with status " + strconv.Itoa(resp.StatusCode))
		}
		return conn, nil
	}
}

// oneByteReader hands out one byte per Read, so a bufio.Reader on top of it
// never holds bytes past the ones it has returned.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}
