package agent

// The HTTP path shared by the fixed-destination reference lookups (cve_lookup,
// precedent_lookup). Both fetch one public record from one configured host, so
// both must honour the same boundaries: the task's selected proxy and CA, its
// target pins, and, when the sandbox is required, its egress policy checked per
// request rather than once at startup.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// policyHTTPClientForTool returns a client for one fixed public host. label is
// the tool name; it names the dialer and appears in every error and block
// message. base is copied, never mutated.
func policyHTTPClientForTool(ctx context.Context, label, proxy, caCert string, base *http.Client) (*http.Client, func(), error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// ARTEX's selected route is explicit in proxy. An empty setting means direct
	// egress, so ambient HTTP(S)_PROXY variables cannot silently change routing.
	transport.Proxy = nil
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
			transport.CloseIdleConnections()
			return nil, func() {}, fmt.Errorf("configured %s proxy is invalid", label)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	if caCert != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, func() {}, fmt.Errorf("configured %s proxy certificate is unavailable", label)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			transport.CloseIdleConnections()
			return nil, func() {}, fmt.Errorf("configured %s proxy certificate is invalid", label)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	_, scoped := intercept.TargetScopeFromContext(ctx)
	dial := intercept.PinnedDialer(label, scoped)
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		if proxyFor := transport.Proxy; proxyFor != nil {
			transport.Proxy = func(request *http.Request) (*url.URL, error) {
				policy := policyFn(request.Context())
				if policy == nil {
					return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", label)
				}
				if _, err := policy.ResolveAndCheck(request.Context(), request.URL.Hostname()); err != nil {
					return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
				}
				return proxyFor(request)
			}
		}
		dial = sandboxScopeDialContextDynamic(label, policyFn, SandboxProxyHop(proxy), dial)
	}
	transport.DialContext = dial
	client := *base
	client.Transport = transport
	return &client, transport.CloseIdleConnections, nil
}
