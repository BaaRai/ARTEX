package vpatch

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProxyShim is an ephemeral loopback reverse proxy backed by an in-memory
// Coraza WAF instance. It sits in front of the target URL during a virtual-patch
// retest round (forwarding through the caller's authorized/sandboxed Transport)
// and enforces candidate SecRules without touching any production WAF.
type ProxyShim struct {
	srv     *http.Server
	ln      net.Listener
	baseURL string

	mu       sync.Mutex
	passed   []Exchange
	blocked  []EvalResult
	maxAudit int
}

// NewProxyShim starts an ephemeral loopback proxy enforcing rulesConf in front
// of upstreamURL. If transport is non-nil, upstream forwarding uses it (so the
// task's sandbox egress policy and target gate stay in force).
func NewProxyShim(upstreamURL, rulesConf string, transport http.RoundTripper) (*ProxyShim, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", upstreamURL)
	}
	waf, err := CompileRules(rulesConf, false)
	if err != nil {
		return nil, err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	if transport != nil {
		rp.Transport = transport
	}
	shim := &ProxyShim{maxAudit: 256}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil {
			limited := io.LimitReader(r.Body, MaxRequestBodyBytes+1)
			raw, readErr := io.ReadAll(limited)
			_ = r.Body.Close()
			if readErr != nil {
				http.Error(w, "failed reading request body", http.StatusBadRequest)
				return
			}
			if len(raw) > MaxRequestBodyBytes {
				http.Error(w, "request body too large for virtual patch shim", http.StatusRequestEntityTooLarge)
				return
			}
			body = raw
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		targetCopy := *u
		targetCopy.Path = r.URL.Path
		targetCopy.RawPath = r.URL.RawPath
		targetCopy.RawQuery = r.URL.RawQuery

		ex := Exchange{
			ID:      fmt.Sprintf("shim-%d", time.Now().UnixNano()),
			Method:  r.Method,
			URL:     targetCopy.String(),
			Headers: r.Header.Clone(),
			Body:    body,
			Source:  "bypass",
		}
		ev, evalErr := EvaluateExchange(waf, ex)
		if evalErr != nil {
			http.Error(w, "virtual patch evaluation failed", http.StatusInternalServerError)
			return
		}
		if ev.Blocked {
			shim.mu.Lock()
			if len(shim.blocked) < shim.maxAudit {
				shim.blocked = append(shim.blocked, ev)
			}
			shim.mu.Unlock()
			status := ev.Status
			if status < 400 || status > 599 {
				status = http.StatusForbidden
			}
			w.Header().Set("X-Artex-Vpatch-Blocked", "true")
			http.Error(w, "blocked by virtual patch", status)
			return
		}
		shim.mu.Lock()
		if len(shim.passed) < shim.maxAudit {
			shim.passed = append(shim.passed, ex)
		}
		shim.mu.Unlock()
		rp.ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback shim: %w", err)
	}
	shim.ln = ln
	shim.baseURL = "http://" + ln.Addr().String()
	shim.srv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = shim.srv.Serve(ln)
	}()
	return shim, nil
}

// URL returns the loopback base URL (http://127.0.0.1:<port>) of the shim.
func (s *ProxyShim) URL() string { return s.baseURL }

// PassedExchanges returns a copy of requests allowed through to upstream.
func (s *ProxyShim) PassedExchanges() []Exchange {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Exchange, len(s.passed))
	copy(out, s.passed)
	return out
}

// BlockedResults returns a copy of requests blocked by Coraza.
func (s *ProxyShim) BlockedResults() []EvalResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EvalResult, len(s.blocked))
	copy(out, s.blocked)
	return out
}

// Close shuts down the ephemeral loopback shim.
func (s *ProxyShim) Close(ctx context.Context) error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}
