package deception

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DeceptionEvent is emitted on every decoy endpoint hit, carrying the decoy ID
// and the correlated timeline of recent real paths probed by the same client.
type DeceptionEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Kind          string    `json:"kind"` // "decoy_hit"
	EndpointID    string    `json:"endpoint_id"`
	ClientIP      string    `json:"client_ip"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Query         string    `json:"query,omitempty"`
	UserAgent     string    `json:"user_agent,omitempty"`
	RecentHistory []string  `json:"recent_history,omitempty"`
}

// Options configures telemetry sinks and transport for Proxy.
type Options struct {
	Transport     http.RoundTripper
	EventWriter   io.Writer
	WebhookURL    string
	WebhookSecret string
	WebhookClient *http.Client
	MaxTrackedIPs int
	HistoryPerIP  int
}

type ipTrail struct {
	paths    []string
	lastSeen time.Time
}

// Proxy is a transparent, deterministic inline deception reverse proxy with
// zero online LLM inference and atomic hot-reloadable policies.
type Proxy struct {
	upstream *url.URL
	rp       *httputil.ReverseProxy
	policy   atomic.Pointer[Policy]

	writeMu     sync.Mutex
	eventWriter io.Writer

	webhookURL    string
	webhookSecret []byte
	webhookClient *http.Client
	webhookCh     chan DeceptionEvent
	webhookDone   chan struct{}
	closeOnce     sync.Once

	histMu        sync.Mutex
	trails        map[string]*ipTrail
	maxTrackedIPs int
	historyPerIP  int
}

// NewProxy constructs a transparent inline deception reverse proxy ahead of upstreamURL.
func NewProxy(upstreamURL string, pol *Policy, opts Options) (*Proxy, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", upstreamURL)
	}
	if pol == nil {
		return nil, fmt.Errorf("policy is required")
	}
	if opts.MaxTrackedIPs <= 0 {
		opts.MaxTrackedIPs = 4096
	}
	if opts.HistoryPerIP <= 0 {
		opts.HistoryPerIP = 16
	}
	p := &Proxy{
		upstream:      u,
		eventWriter:   opts.EventWriter,
		webhookURL:    strings.TrimSpace(opts.WebhookURL),
		webhookSecret: []byte(opts.WebhookSecret),
		webhookClient: opts.WebhookClient,
		trails:        map[string]*ipTrail{},
		maxTrackedIPs: opts.MaxTrackedIPs,
		historyPerIP:  opts.HistoryPerIP,
	}
	if p.webhookClient == nil {
		p.webhookClient = &http.Client{Timeout: 5 * time.Second}
	}
	p.policy.Store(pol)

	rp := httputil.NewSingleHostReverseProxy(u)
	if opts.Transport != nil {
		rp.Transport = opts.Transport
	}
	rp.ModifyResponse = p.modifyResponse
	p.rp = rp

	if p.webhookURL != "" {
		p.webhookCh = make(chan DeceptionEvent, 256)
		p.webhookDone = make(chan struct{})
		go p.webhookLoop()
	}
	return p, nil
}

// SwapPolicy atomically replaces the active deception policy (for SIGHUP hot-reload).
func (p *Proxy) SwapPolicy(pol *Policy) {
	if pol != nil {
		p.policy.Store(pol)
	}
}

// Close flushes and stops the background webhook worker.
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		if p.webhookCh != nil {
			close(p.webhookCh)
			<-p.webhookDone
		}
	})
}

func clientIPFromRequest(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return xff
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (p *Proxy) recordRealPath(ip, method, reqPath string) {
	if ip == "" {
		return
	}
	entry := method + " " + reqPath
	now := time.Now()
	p.histMu.Lock()
	defer p.histMu.Unlock()
	if len(p.trails) >= p.maxTrackedIPs && p.trails[ip] == nil {
		// Evict one oldest entry to bound memory.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range p.trails {
			if oldestKey == "" || v.lastSeen.Before(oldestTime) {
				oldestKey, oldestTime = k, v.lastSeen
			}
		}
		if oldestKey != "" {
			delete(p.trails, oldestKey)
		}
	}
	tr := p.trails[ip]
	if tr == nil {
		tr = &ipTrail{}
		p.trails[ip] = tr
	}
	tr.lastSeen = now
	tr.paths = append(tr.paths, entry)
	if len(tr.paths) > p.historyPerIP {
		tr.paths = tr.paths[len(tr.paths)-p.historyPerIP:]
	}
}

func (p *Proxy) snapshotHistory(ip string) []string {
	p.histMu.Lock()
	defer p.histMu.Unlock()
	tr := p.trails[ip]
	if tr == nil || len(tr.paths) == 0 {
		return nil
	}
	out := make([]string, len(tr.paths))
	copy(out, tr.paths)
	return out
}

func (p *Proxy) emitEvent(ev DeceptionEvent) {
	if p.eventWriter != nil {
		if raw, err := json.Marshal(ev); err == nil {
			p.writeMu.Lock()
			_, _ = p.eventWriter.Write(append(raw, '\n'))
			p.writeMu.Unlock()
		}
	}
	if p.webhookCh != nil {
		select {
		case p.webhookCh <- ev:
		default:
			// Non-blocking drop on overflow so slow webhooks never add latency to the data plane.
		}
	}
}

func (p *Proxy) webhookLoop() {
	defer close(p.webhookDone)
	for ev := range p.webhookCh {
		raw, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.webhookURL, bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if len(p.webhookSecret) > 0 {
				mac := hmac.New(sha256.New, p.webhookSecret)
				_, _ = mac.Write(raw)
				req.Header.Set("X-Artex-Deception-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
			}
			resp, derr := p.webhookClient.Do(req)
			if derr == nil && resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}
		cancel()
	}
}

// ServeHTTP handles incoming HTTP requests deterministically: decoy endpoints
// are answered directly without touching upstream; all other requests are
// proxied transparently with optional response-path decoy cue transforms.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	pol := p.policy.Load()
	ip := clientIPFromRequest(r)

	if ep := pol.MatchEndpoint(r.Method, r.URL.Path); ep != nil {
		p.emitEvent(DeceptionEvent{
			Timestamp:     time.Now().UTC(),
			Kind:          "decoy_hit",
			EndpointID:    ep.ID,
			ClientIP:      ip,
			Method:        r.Method,
			Path:          r.URL.Path,
			Query:         r.URL.RawQuery,
			UserAgent:     r.UserAgent(),
			RecentHistory: p.snapshotHistory(ip),
		})
		for k, vals := range ep.Respond.Headers {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		status := ep.Respond.Status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, ep.Respond.Text)
		return
	}

	p.recordRealPath(ip, r.Method, r.URL.Path)
	p.rp.ServeHTTP(w, r)
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	pol := p.policy.Load()
	if pol == nil || resp == nil || resp.Request == nil {
		return nil
	}
	transforms := pol.MatchTransforms(resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, resp.Header)
	if len(transforms) == 0 {
		return nil
	}

	// Apply header transforms unconditionally.
	needBody := false
	for _, tr := range transforms {
		for k, v := range tr.Replace.Headers {
			resp.Header.Set(k, v)
		}
		if len(tr.Replace.Body) > 0 {
			needBody = true
		}
	}
	if !needBody || resp.Body == nil {
		return nil
	}
	// Never corrupt compressed or unknown-encoding streams.
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil
	}
	if resp.ContentLength > MaxTransformBodyBytes {
		return nil
	}

	limited := io.LimitReader(resp.Body, MaxTransformBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(raw) > MaxTransformBodyBytes {
		// Reconstruct original body stream untouched without failing the request.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(raw), resp.Body),
			Closer: resp.Body,
		}
		return nil
	}
	_ = resp.Body.Close()

	modified := string(raw)
	for _, tr := range transforms {
		for _, rep := range tr.Replace.Body {
			modified = strings.Replace(modified, rep.Search, rep.Replace, rep.Count)
		}
	}
	outBytes := []byte(modified)
	resp.Body = io.NopCloser(bytes.NewReader(outBytes))
	resp.ContentLength = int64(len(outBytes))
	resp.Header.Set("Content-Length", strconv.Itoa(len(outBytes)))
	return nil
}
