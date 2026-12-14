package validators

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"time"
)

// maxCaptureBody caps how much response body is retained per capture: probe
// signatures live in the leading bytes, and evidence strings stay short.
const maxCaptureBody = 8 << 20

// requestFromSnapshot rebuilds the recorded request. Callers pass a ctx with
// the per-probe deadline already attached. Framing headers (Content-Length,
// Transfer-Encoding) are dropped: the transport recomputes them from the body
// it actually sends, so a mutated probe body cannot desync them. Accept-Encoding
// is dropped too: an explicit one stops the transport from decoding gzip, and
// every body check would then read compressed bytes.
func requestFromSnapshot(ctx context.Context, snap Snapshot) (*http.Request, error) {
	var body io.Reader
	if len(snap.Body) > 0 {
		body = bytes.NewReader(snap.Body)
	}
	req, err := http.NewRequestWithContext(ctx, snap.Method, snap.URL, body)
	if err != nil {
		return nil, err
	}
	for k, vs := range snap.Headers {
		switch textproto.CanonicalMIMEHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Accept-Encoding":
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req, nil
}

// DirectClient returns a Client that performs plain requests: routed through
// proxyURL when set (the task recording proxy in production validation),
// otherwise strictly direct — environment proxies are deliberately ignored so
// test and validation behavior are identical everywhere. TLS is verified
// against the system pool except in proxy mode, where the task MITM re-signs.
func DirectClient(proxyURL string) Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: proxyURL != ""},
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	// Redirects are returned, not followed: a probe must observe the target's
	// own reaction, and the validator must never dial where a redirect points.
	return &httpClient{c: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type httpClient struct{ c *http.Client }

func (h *httpClient) Do(ctx context.Context, req *http.Request) (*Capture, error) {
	start := time.Now()
	resp, err := h.c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCaptureBody))
	if err != nil {
		return nil, err
	}
	return &Capture{Status: resp.StatusCode, Body: body, Latency: time.Since(start)}, nil
}

// snapshotHeaderValue reads one header from a snapshot's raw header map,
// case-insensitively (recorded keys keep their original casing).
func snapshotHeaderValue(h map[string][]string, name string) string {
	canon := textproto.CanonicalMIMEHeaderKey(name)
	for k, vs := range h {
		if textproto.CanonicalMIMEHeaderKey(k) == canon && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}
