package sandbox

// UpstreamChain (PR3) routes the outbound leg of an EgressProxy through an
// upstream HTTP proxy — the per-task PEP (Plane 1, artex-pep-<task>:8080) —
// instead of dialling the target directly. The policy still decides first and
// logs as before; only ALLOWED traffic leaves, and it leaves through the PEP,
// so there is no direct-internet bypass.
//
// TLS trust: the PEP terminates CONNECT tunnels with its own MITM CA, so the
// transport here trusts ARTEX_UPSTREAM_CA_FILE (the PEP's exported public
// cert, mounted read-only into the egress proxy container) when provided.
// Without it the PEP's certificates verify against the system pool only.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// UpstreamChain is the configured upstream proxy of one egress proxy.
type UpstreamChain struct {
	// URL is the upstream proxy, e.g. http://172.30.0.2:8080 (the per-task
	// PEP's Plane 1). Only the http scheme is accepted: the PEP speaks plain
	// HTTP proxy protocol on its control leg.
	URL *url.URL
	// CAFile is an optional PEM bundle of CA certificates the upstream's
	// MITM'd TLS must verify against (the PEP's public cert). Empty keeps
	// the system pool.
	CAFile string

	roots    *x509.CertPool
	caLoaded bool
}

// NewUpstreamChain parses and validates the upstream proxy configuration.
// An unusable configuration is an error, never a silent fallback to direct
// egress (fail closed).
func NewUpstreamChain(rawURL, caFile string) (*UpstreamChain, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy URL %q: %w", rawURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("upstream proxy URL %q must be http or https", rawURL)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream proxy URL %q has no host:port", rawURL)
	}
	uc := &UpstreamChain{URL: u, CAFile: caFile}
	if caFile != "" {
		roots, err := loadCAPEM(caFile)
		if err != nil {
			return nil, err
		}
		uc.roots = roots
		uc.caLoaded = true
	}
	return uc, nil
}

// loadCAPEM reads a PEM file and requires at least one certificate in it.
func loadCAPEM(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read upstream CA file %s: %w", path, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("upstream CA file %s holds no PEM certificates", path)
	}
	return roots, nil
}

// tlsConfig returns the TLS config that trusts the upstream's CA, or nil
// when no CA file is configured (system pool).
func (u *UpstreamChain) tlsConfig() *tls.Config {
	if !u.caLoaded {
		return nil
	}
	return &tls.Config{RootCAs: u.roots}
}

// connect opens a CONNECT tunnel to target through the upstream proxy and
// returns the established connection with any buffered bytes preserved.
// A non-200 answer (the PEP refused the tunnel, e.g. out-of-scope) is an
// error: the caller maps it to 502 with the upstream's status in the message.
func (u *UpstreamChain) connect(ctx context.Context, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.URL.Host)
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy %s: %w", u.URL.Host, err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	// Handwritten CONNECT, the way CaptureChain.connect does it: no reliance
	// on http.Request.Write's CONNECT branch.
	auth := ""
	if u.URL.User != nil {
		pass, _ := u.URL.User.Password()
		auth = "Proxy-Authorization: Basic " + basicAuthHeaderValue(u.URL.User.Username(), pass) + "\r\n"
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, auth); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send CONNECT to upstream proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response from upstream proxy: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy answered CONNECT with %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// basicAuthHeaderValue encodes user:password for Proxy-Authorization.
func basicAuthHeaderValue(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// transport returns an http.Transport that sends every request through the
// upstream proxy (absolute-URI for plain HTTP, CONNECT for https) and trusts
// its CA for the TLS leg.
func (u *UpstreamChain) transport() *http.Transport {
	tr := &http.Transport{
		Proxy:             http.ProxyURL(u.URL),
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	if tc := u.tlsConfig(); tc != nil {
		tr.TLSClientConfig = tc
	}
	return tr
}
