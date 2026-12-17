package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"log"
	"net"
	"net/url"
	"os"
	"sync/atomic"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/fingerprint"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/torctl"
	actool "github.com/Autumn-27/norma/tool"
)

// webFetchSuppressed, when true, makes withWebFetch a no-op: every agent runs
// without the Go WebFetch tool, so all HTTP egress goes through the browser MCP
// (real Chromium dialled over the Tor SOCKS5 proxy) instead of the Go client.
// This kills the Go HTTP/2-frame + round-robin-profile fingerprint leak: the
// target sees a genuine Chrome ClientHello, h2 SETTINGS and header order.
// Set once at manager load and on the disable_webfetch settings toggle; read
// per run, so the toggle takes effect without rebuilding the agent.
var webFetchSuppressed atomic.Bool

// SetWebFetchSuppressed forces every agent to drop the Go WebFetch tool so HTTP
// attacks ride the browser MCP (Chromium via Tor). Read per run by withWebFetch.
func SetWebFetchSuppressed(on bool) { webFetchSuppressed.Store(on) }

// withWebFetch returns tools plus the WebFetch tool of an agent session. Every
// agent kind builds WebFetch here, one tool per run, so that its configuration
// can depend on the run: every redirect hop goes through the target gate
// (intercept.RedirectCheck), and every connection through the pinned dialer
// (intercept.PinnedDialer), on the client that uses proxy and on the direct
// retry client alike. ctx is the context of the run: when it carries a target
// scope the dialer never connects without one, and when that scope's gate is
// on the direct retry is turned off for the run, since it would leave without
// the proxy. The tool is added after the session's own tools, where agentcore
// adds it, so the tool list keeps its order. caCert is the recording proxy's
// CA, trusted to verify the HTTPS it re-signs. Each call goes through the shared
// egress governor (see governedFetch). tools is not modified.
//
// The transport is built by fingerprint.Transport so the TLS ClientHello is
// shaped by uTLS (see fingerprint/fingerprint.go). The dialer it wraps applies
// the target gate first (intercept.PinnedDialer) and then reaches the origin
// through proxy when one is set: a SOCKS5/HTTP proxy is dialled by
// fingerprint.Proxy, which the pinned dialer alone cannot express because the
// uTLS transport carries no http.Transport.Proxy. caCert, when set, is loaded
// into the trust pool so the recording proxy's re-signed certificates verify.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	if webFetchSuppressed.Load() {
		// WebFetch dropped: the agent has no Go HTTP tool, so HTTP attacks ride
		// the browser MCP (Chromium via Tor). tools is returned unchanged.
		return tools
	}
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	pinned := intercept.PinnedDialer("WebFetch", scoped)
	dial := gatedProxyDial(pinned, proxy, gated)
	webFetch := actool.NewWebFetch(actool.WebFetchConfig{
		Transport:          torctl.RoundTripper(fingerprint.RoundTripper(dial, loadCapPool(caCert), false)),
		CheckRedirect:      intercept.RedirectCheck("WebFetch"),
		DisableDirectRetry: gated})
	return append(tools[:len(tools):len(tools)], governedFetch{webFetch})
}

// gatedProxyDial returns a DialFunc that first runs the target gate (pinned)
// and then reaches the origin. With an empty proxyRaw the pinned dialer is the
// whole answer. With a proxy set the origin is reached through it — SOCKS5 via
// golang.org/x/net/proxy or HTTP(S) via CONNECT (fingerprint.Proxy) — while the
// gate still decides which addresses the raw connection may open. The gate is
// applied to the proxy hop itself: PinnedDialer is handed the proxy address when
// a proxy is configured, so the approval rules see the egress the call actually
// takes, exactly as they did when http.Transport dialled the proxy.
//
// With the gate off a failed proxy dial falls back to a direct connection, the
// no-proxy retry the tool used to make: with a Transport configured the retry
// client reuses that transport unchanged, so the fallback has to live in the
// dialer. With the gate on there is no fallback — the proxy error is the answer.
func gatedProxyDial(pinned func(ctx context.Context, network, addr string) (net.Conn, error), proxyRaw string, gated bool) fingerprint.DialFunc {
	if proxyRaw == "" {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pinned(ctx, network, addr)
		}
	}
	through := fingerprint.Proxy(proxyRaw)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		// With the gate on the gate runs on the proxy address, so the approval
		// rules see the egress the call takes; the proxy dialler then carries the
		// connection to the origin. addr is the origin, but the raw connection is
		// opened to the proxy, so the gate is asked about the proxy. With the gate
		// off there are no rules to apply, so the gate check is skipped: the proxy
		// is tried directly and a failed proxy dial falls back to a direct one.
		if gated {
			proxyHost := proxyAddress(proxyRaw)
			if _, err := pinned(ctx, network, proxyHost); err != nil {
				return nil, err
			}
		}
		conn, err := through(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		if !gated {
			log.Printf("[webfetch] proxy %s failed (%v); falling back to direct", proxyRaw, err)
			return pinned(ctx, network, addr)
		}
		return nil, err
	}
}

// proxyAddress extracts host:port from a proxy URL for the gate to judge.
func proxyAddress(proxyRaw string) string {
	u, err := url.Parse(proxyRaw)
	if err != nil || u.Host == "" {
		return proxyRaw
	}
	return u.Host
}

// loadCapPool builds an *x509.CertPool from a PEM CA file path, merged with the
// system roots. An empty path returns nil (system roots only). A file that
// cannot be read is surfaced at fetch time rather than at build time, so a bad
// path fails the call, not the session.
func loadCapPool(caCert string) *x509.CertPool {
	if caCert == "" {
		return nil
	}
	pem, err := os.ReadFile(caCert)
	if err != nil {
		return nil
	}
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if pool.AppendCertsFromPEM(pem) {
		return pool
	}
	return nil
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type governedFetch struct {
	actool.CoreTool
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}
