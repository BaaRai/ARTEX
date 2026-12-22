// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// protocolVersion is the newest MCP revision this client speaks; older
// revisions are offered as fallbacks during initialize.
const protocolVersion = "2025-11-25"
const legacySSEProtocolVersion = "2024-11-05"

// mcpMaxRPCBytes is the largest JSON-RPC response (JSON body or SSE data
// payload) the client will buffer. A remote MCP server is untrusted.
const mcpMaxRPCBytes = 8 << 20

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

// Client is a connection to one remote MCP server. New uses Streamable HTTP;
// NewSSE uses the legacy GET /sse + POST /message transport.
type Client struct {
	server  string
	url     string
	headers map[string]string
	http    *http.Client

	mu        sync.Mutex
	nextID    int
	sessionID string
	// initialized is set once initialize succeeds. Until then the
	// MCP-Protocol-Version header is omitted: the spec requires it on requests
	// after initialization, and the offered version already travels in the
	// initialize body.
	initialized bool

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCtx    context.Context
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	// requestTimeout bounds each legacy POST (0 = bounded only by the caller ctx).
	requestTimeout time.Duration
	pendingMu      sync.Mutex
	pending        map[int]chan *rpcResponse
	streamErr      chan error
	// streamAccepting gates ordinary legacy calls while a replacement stream
	// has not finished its initialize handshake yet.
	streamAccepting atomic.Bool
	protocol        string
	// instructions is the optional guidance returned by initialize; exposed
	// through Instructions.
	instructions string
	// toolsDirty records a notifications/tools/list_changed from the server so
	// a later Tools() call knows the cached list is stale.
	toolsDirty atomic.Bool
	// closed marks the client as closed/revoked so Close and Revoke are
	// idempotent and no further outbound calls are initiated.
	closed      atomic.Bool
	closeCtx    context.Context
	closeCancel context.CancelFunc
	// replySem bounds the ping replies in flight: answering the server must not
	// block the reader that dispatches call responses, nor grow without bound.
	replySem chan struct{}
}

// mcpMaxConcurrentReplies bounds outstanding ping replies per client.
const mcpMaxConcurrentReplies = 4

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		for i := 0; i < len(clean); i++ {
			if !headerTokenByte(clean[i]) {
				return nil, fmt.Errorf("invalid HTTP header name %q", key)
			}
		}
		// A header value is operator input, not a place to smuggle a second
		// header line: Go's transport would reject it, but fail with our own
		// clear error at save/connect time.
		if strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header value for %q: must not contain CR or LF", key)
		}
		out[clean] = value
	}
	return out, nil
}

// headerTokenByte follows RFC 7230's token rule: a header name is a token, so
// spaces and control characters are refused before Go's transport refuses the
// whole request.
func headerTokenByte(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// applyHeaders attaches configured headers to a request. Go's HTTP transport
// ignores Header["Host"]; the virtual host must be set on Request.Host.
func applyHeaders(req *http.Request, headers map[string]string) {
	for key, value := range headers {
		if strings.EqualFold(key, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(key, value)
	}
}

// originKey returns the scheme, host and effective port of u, in a form two
// URLs can be compared with. Empty means u is not an absolute http(s) URL with
// a host.
func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	var port string
	switch scheme {
	case "http":
		port = "80"
	case "https":
		port = "443"
	default:
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// sameOrigin reports whether u has the same scheme, host and effective port as
// base.
func sameOrigin(base, u *url.URL) bool {
	key := originKey(base)
	return key != "" && key == originKey(u)
}

// redirectPolicy refuses a redirect that leaves the origin of the configured
// endpoint, so a remote MCP server cannot retarget authenticated requests.
func redirectPolicy(base *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("mcp: stopped after 10 redirects")
		}
		if !sameOrigin(base, req.URL) {
			return fmt.Errorf("mcp: refusing a redirect to another origin: %s", req.URL.Redacted())
		}
		return nil
	}
}

// parseMCPURL parses and validates a configured MCP endpoint URL.
func parseMCPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("mcp url: %w", err)
	}
	if originKey(u) == "" {
		return nil, fmt.Errorf("mcp url must be an absolute http or https URL with a host: %q", raw)
	}
	return u, nil
}

// Options configures one MCP connection.
type Options struct {
	// Insecure skips TLS certificate verification (self-signed servers).
	Insecure bool
	// TimeoutSeconds bounds each request; 0 means the transport default
	// (120s for Streamable HTTP, no bound on the long-lived SSE stream).
	TimeoutSeconds int
	// CACert is a PEM root CA to trust in addition to the system pool.
	CACert string
}

// New connects to a remote MCP endpoint and performs the initialize handshake.
// headers are sent on every request (Authorization, custom API keys, …).
// When insecure is true, TLS certificate verification is skipped so servers that
// present a self-signed certificate can still be reached (issue #108).
// timeoutSeconds bounds each request (handshake, tools/list, one tools/call); 0
// falls back to the 120s default. Analysis servers with minutes-long tool calls
// raise it per server.
func New(ctx context.Context, server, url string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	return NewWithOptions(ctx, server, url, headers, Options{Insecure: insecure, TimeoutSeconds: timeoutSeconds})
}

// NewWithOptions is New with TLS/CA and timeout options in one value.
func NewWithOptions(ctx context.Context, server, url string, headers map[string]string, opts Options) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	timeout := 120 * time.Second
	if opts.TimeoutSeconds > 0 {
		timeout = time.Duration(opts.TimeoutSeconds) * time.Second
	}
	base, err := parseMCPURL(url)
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if opts.CACert != "" {
		roots, err = ParseCACert(opts.CACert)
		if err != nil {
			return nil, err
		}
	}
	hc := &http.Client{Timeout: timeout, CheckRedirect: redirectPolicy(base), Transport: mcpTransport(opts.Insecure, roots)}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	c := &Client{
		server:      server,
		url:         url,
		headers:     cleanHeaders,
		http:        hc,
		protocol:    protocolVersion,
		replySem:    make(chan struct{}, mcpMaxConcurrentReplies),
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
	}
	if err := c.initialize(ctx); err != nil {
		closeCancel()
		return nil, err
	}
	return c, nil
}

// NewSSE connects to the legacy MCP SSE transport: a long-lived GET /sse
// announces a per-session POST /message endpoint, while JSON-RPC responses are
// delivered asynchronously as SSE message events.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	return NewSSEWithTimeout(ctx, server, sseURL, headers, insecure, 0)
}

// NewSSEWithTimeout is NewSSE with a per-request timeout (seconds, 0 = none)
// applied to the POSTs; the long-lived SSE stream itself stays unbounded.
func NewSSEWithTimeout(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	return NewSSEWithOptions(ctx, server, sseURL, headers, Options{Insecure: insecure, TimeoutSeconds: timeoutSeconds})
}

// NewSSEWithOptions is the legacy SSE client with TLS/CA and timeout options.
func NewSSEWithOptions(ctx context.Context, server, sseURL string, headers map[string]string, opts Options) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	base, err := parseMCPURL(sseURL)
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if opts.CACert != "" {
		roots, err = ParseCACert(opts.CACert)
		if err != nil {
			return nil, err
		}
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base), Transport: mcpTransport(opts.Insecure, roots)} // the SSE stream is intentionally long-lived.
	streamCtx, cancel := context.WithCancel(context.Background())
	// Honor ctx during the initial GET /sse + endpoint handshake without
	// tying the long-lived SSE stream lifetime to the handshake context.
	stopHandshake := context.AfterFunc(ctx, cancel)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		stopHandshake()
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	applyHeaders(req, cleanHeaders)
	resp, err := hc.Do(req)
	if err != nil {
		stopHandshake()
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := readSnippet(resp.Body)
		resp.Body.Close()
		stopHandshake()
		cancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, snippet)
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, base)
	if err != nil {
		resp.Body.Close()
		stopHandshake()
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stopHandshake() {
		resp.Body.Close()
		cancel()
		return nil, ctx.Err()
	}
	requestTimeout := time.Duration(0)
	if opts.TimeoutSeconds > 0 {
		requestTimeout = time.Duration(opts.TimeoutSeconds) * time.Second
	}
	c := &Client{
		server:         server,
		url:            sseURL,
		headers:        cleanHeaders,
		http:           hc,
		requestTimeout: requestTimeout,
		legacySSE:      true,
		messageURL:     endpoint,
		streamBody:     resp.Body,
		streamCtx:      streamCtx,
		streamCancel:   cancel,
		streamDone:     make(chan struct{}),
		pending:        make(map[int]chan *rpcResponse),
		streamErr:      make(chan error, 1),
		protocol:       legacySSEProtocolVersion,
		replySem:       make(chan struct{}, mcpMaxConcurrentReplies),
	}
	c.streamAccepting.Store(true)
	go c.readLegacySSE(reader)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// readLimitedLine reads one line, delimiter included, and refuses a line
// longer than max. ReadString would buffer the whole line, and a legacy SSE
// peer can withhold the newline.
func readLimitedLine(r *bufio.Reader, max int) (string, error) {
	if max < 0 {
		max = 0
	}
	var b strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > max || b.Len() > max-len(frag) {
			return "", fmt.Errorf("mcp sse line exceeds %d bytes", max)
		}
		b.Write(frag)
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) || len(frag) == 0 {
			return b.String(), err
		}
	}
}

// readSSEEndpoint reads the message endpoint announced by the SSE stream. The
// endpoint must stay on the origin of the configured SSE URL: the POSTs that
// follow carry the operator's headers, and a remote server must not be able to
// retarget them.
func readSSEEndpoint(r *bufio.Reader, base *url.URL) (string, error) {
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", err)
		}
		if u.User != nil {
			return "", errors.New("mcp sse endpoint must not carry userinfo")
		}
		abs := u
		if !u.IsAbs() {
			abs = base.ResolveReference(u)
		}
		if !sameOrigin(base, abs) {
			return "", fmt.Errorf("mcp sse endpoint %q is not on the configured origin", abs.Redacted())
		}
		return abs.String(), nil
	}
}

// legacyInitCtxKey marks a context carrying an internal (re)initialize call,
// which bypasses the reconnect admission gate.
type legacyInitCtxKey struct{}

func legacyInitCtx(ctx context.Context) context.Context {
	return context.WithValue(ctx, legacyInitCtxKey{}, true)
}

func isLegacyInitCall(ctx context.Context) bool {
	v, _ := ctx.Value(legacyInitCtxKey{}).(bool)
	return v
}

// failPendingLegacy fails every outstanding call of the disconnected stream
// generation with a transport error. The calls are not replayed: they may
// have side effects, and a reconnected stream is a new session that cannot
// answer for the old one.
func (c *Client) failPendingLegacy(err error) {
	if err == nil {
		err = errors.New("mcp sse stream closed")
	}
	c.pendingMu.Lock()
	c.streamAccepting.Store(false)
	pending := c.pending
	c.pending = make(map[int]chan *rpcResponse)
	c.pendingMu.Unlock()
	resp := &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32000, Message: "mcp sse stream disconnected: " + err.Error()}}
	for _, ch := range pending {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	attempt := 0
	reconnected := false
	for {
		var done chan error
		if r != nil {
			done = make(chan error, 1)
			reader := r
			var initCancel context.CancelFunc
			var initCancelMu sync.Mutex
			go func() {
				err := c.readLegacyStream(reader)
				initCancelMu.Lock()
				cancel := initCancel
				initCancelMu.Unlock()
				if cancel != nil {
					cancel()
				}
				done <- err
			}()
			if reconnected {
				// A replacement stream is a replacement session on strict
				// servers: complete initialize before admitting ordinary
				// calls. The reader goroutine above stays live to dispatch
				// the initialize response, and cancels initCtx if the
				// replacement stream ends before initialize completes.
				initCtx, cancel := context.WithCancel(legacyInitCtx(c.streamCtx))
				if c.requestTimeout > 0 {
					var tcancel context.CancelFunc
					initCtx, tcancel = context.WithTimeout(initCtx, c.requestTimeout)
					origCancel := cancel
					cancel = func() {
						tcancel()
						origCancel()
					}
				}
				initCancelMu.Lock()
				initCancel = cancel
				initCancelMu.Unlock()
				err := c.initialize(initCtx)
				initCancelMu.Lock()
				initCancel = nil
				initCancelMu.Unlock()
				cancel()
				if err != nil {
					c.mu.Lock()
					body := c.streamBody
					c.mu.Unlock()
					if body != nil {
						_ = body.Close()
					}
					_ = <-done
					c.failPendingLegacy(err)
					r = nil
					reconnected = false
					attempt++
				} else {
					attempt = 0
					c.streamAccepting.Store(true)
					reconnected = false
				}
			}
		}
		if r != nil {
			err := <-done
			if c.streamCtx.Err() != nil {
				return
			}
			// The stream ended: outstanding calls of this generation fail
			// now instead of waiting for a caller deadline that may never
			// come, and new calls wait for the replacement session.
			c.streamAccepting.Store(false)
			c.failPendingLegacy(err)
		}
		if c.streamCtx.Err() != nil {
			return
		}
		// Reconnect with capped backoff instead of leaving every later call
		// on a dead transport.
		select {
		case <-c.streamCtx.Done():
			return
		case <-time.After(legacyReconnectDelay(attempt)):
		}
		next, err := c.reconnectLegacySSE()
		if err != nil {
			attempt++
			r = nil
			continue
		}
		r = next
		reconnected = true
	}
}

// legacyReconnectMaxBackoff caps the SSE reconnect delay.
const legacyReconnectMaxBackoff = 30 * time.Second

// legacyReconnectDelay is the capped exponential backoff for attempt (0-based):
// 1s, 2s, 4s … up to the cap.
func legacyReconnectDelay(attempt int) time.Duration {
	d := time.Second
	for i := 0; i < attempt && d < legacyReconnectMaxBackoff; i++ {
		d *= 2
	}
	return min(d, legacyReconnectMaxBackoff)
}

// reconnectLegacySSE re-opens the SSE stream after it ended, re-reads the
// endpoint event (the server may announce a new message URL) and swaps the
// stream body. The old body is closed.
func (c *Client) reconnectLegacySSE() (*bufio.Reader, error) {
	base, err := parseMCPURL(c.url)
	if err != nil {
		return nil, err
	}
	// The GET context must outlive this function: it also controls reads from
	// the stream body. The handshake deadline therefore CANCELS that context
	// instead of only closing the body: with a server that never answers the
	// GET, http.Do itself must be unblocked too. On success the context stays
	// alive (a cancel would kill the stream) and is cancelled when the body
	// closes.
	hctx, hcancel := context.WithCancel(c.streamCtx)
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, c.url, nil)
	if err != nil {
		hcancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	applyHeaders(req, c.headers)
	handshake := time.AfterFunc(30*time.Second, hcancel)
	defer handshake.Stop()
	resp, err := c.http.Do(req)
	if err != nil {
		hcancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := readSnippet(resp.Body)
		resp.Body.Close()
		hcancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, snippet)
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, base)
	if err != nil {
		resp.Body.Close()
		hcancel()
		return nil, err
	}
	handshake.Stop()
	c.mu.Lock()
	old := c.streamBody
	c.streamBody = &cancelOnClose{ReadCloser: resp.Body, cancel: hcancel}
	c.messageURL = endpoint
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return reader, nil
}

// cancelOnClose releases the context that owns an SSE stream when the stream
// body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// readLegacyStream consumes frames until the stream ends.
func (c *Client) readLegacyStream(r *bufio.Reader) error {
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		var frame struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(payload, &frame); err != nil {
			continue
		}
		// Server-initiated traffic (ping, list_changed) has a method, not a
		// response to one of our pending calls. Its id is a RequestId, which
		// may be a string or zero: decode it separately from our own ids.
		if frame.Method != "" {
			c.handleServerMessage(frame.ID, frame.Method, true)
			continue
		}
		var response rpcResponse
		if err := json.Unmarshal(payload, &response); err != nil || response.ID == 0 {
			continue
		}
		c.pendingMu.Lock()
		ch := c.pending[response.ID]
		delete(c.pending, response.ID)
		c.pendingMu.Unlock()
		if ch != nil {
			ch <- &response
		}
	}
}

func (c *Client) initialize(ctx context.Context) error {
	versions := []string{protocolVersion, "2025-06-18", "2025-03-26"}
	if c.legacySSE {
		versions = []string{legacySSEProtocolVersion}
	}
	for i, version := range versions {
		c.mu.Lock()
		c.protocol = version
		c.mu.Unlock()
		result, err := c.call(ctx, "initialize", map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
		})
		if err != nil {
			if i+1 < len(versions) && isUnsupportedVersion(err) {
				continue
			}
			return err
		}
		var negotiated struct {
			ProtocolVersion string `json:"protocolVersion"`
			Instructions    string `json:"instructions"`
		}
		c.mu.Lock()
		if json.Unmarshal(result, &negotiated) == nil {
			if negotiated.ProtocolVersion != "" {
				c.protocol = negotiated.ProtocolVersion
			}
			c.instructions = negotiated.Instructions
		}
		c.initialized = true
		c.mu.Unlock()
		return c.notify(ctx, "notifications/initialized", map[string]any{})
	}
	return fmt.Errorf("mcp: no supported protocol version")
}

// Instructions returns the guidance the server sent in initialize (may be
// empty). It is advisory context for the model, not a tool.
func (c *Client) Instructions() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.instructions
}

// ToolsChanged reports whether the server announced a tools/list change since
// the last Tools() call. The assembly connects once per run, so a changed list
// is picked up on the next run.
func (c *Client) ToolsChanged() bool { return c.toolsDirty.Load() }

// isUnsupportedVersion reports whether err is a server rejecting the offered
// protocol version: the spec's "Unsupported protocol version" (JSON-RPC -32602,
// or an HTTP 400 on the MCP-Protocol-Version header) or the
// UNSUPPORTED_PROTOCOL_VERSION code some servers return instead.
func isUnsupportedVersion(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unsupported protocol version") ||
		strings.Contains(msg, "unsupported_protocol_version")
}

// Tools lists the server's tools and adapts them to CoreTools. It follows
// tools/list pagination (nextCursor) with a page cap and a no-progress guard:
// a remote server is untrusted and could otherwise loop the client forever.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	const maxPages = 100
	c.toolsDirty.Store(false) // this listing is the answer to any pending list_changed
	var out []actool.CoreTool
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < maxPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var res struct {
			Tools      []remoteTool `json:"tools"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, err
		}
		for _, rt := range res.Tools {
			// An empty or "__"-containing name makes mcp__server__tool ambiguous,
			// and a duplicate would silently shadow an earlier tool in the agent's
			// tool set. The task path rejects the same shapes (server/mcp_sandbox.go).
			if strings.TrimSpace(rt.Name) == "" || strings.Contains(rt.Name, "__") || seen[rt.Name] {
				return nil, fmt.Errorf("mcp %s: invalid or duplicate tool name %q", c.server, rt.Name)
			}
			seen[rt.Name] = true
			out = append(out, c.wrap(rt))
		}
		if res.NextCursor == "" {
			return out, nil
		}
		if res.NextCursor == cursor {
			return nil, fmt.Errorf("mcp %s: tools/list cursor did not advance", c.server)
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("mcp %s: tools/list did not finish after %d pages", c.server, maxPages)
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// mcpContentBlock is one content block of a tools/call result. MCP allows more
// than text: images, audio and embedded resources carry base64 payloads.
type mcpContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Data     string `json:"data"`
	MimeType string `json:"mimeType"`
	Resource *struct {
		URI      string `json:"uri"`
		MimeType string `json:"mimeType"`
		Text     string `json:"text"`
		Blob     string `json:"blob"`
	} `json:"resource"`
}

// renderMCPContent flattens content blocks into the text an agent reads.
// Non-text payloads are not injected into the model context (they are binary
// data): each becomes an explicit placeholder with its type and size, so a
// result is never silently dropped.
func renderMCPContent(blocks []mcpContentBlock) string {
	var b strings.Builder
	for _, blk := range blocks {
		switch blk.Type {
		case "text":
			b.WriteString(blk.Text)
		case "image", "audio":
			fmt.Fprintf(&b, "\n[%s content (%s) omitted: %d base64 chars]\n", blk.Type, blk.MimeType, len(blk.Data))
		case "resource":
			if blk.Resource != nil {
				if blk.Resource.Text != "" {
					fmt.Fprintf(&b, "\n[resource %s]\n%s\n", blk.Resource.URI, blk.Resource.Text)
				} else {
					fmt.Fprintf(&b, "\n[resource %s (%s) omitted: %d base64 chars]\n", blk.Resource.URI, blk.Resource.MimeType, len(blk.Resource.Blob))
				}
			}
		default:
			if blk.Type != "" {
				fmt.Fprintf(&b, "\n[%s content omitted]\n", blk.Type)
			}
		}
	}
	return b.String()
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args any
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			raw, err := c.call(ctx, "tools/call", map[string]any{"name": rt.Name, "arguments": args})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var res struct {
				Content []mcpContentBlock `json:"content"`
				IsError bool              `json:"isError"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return actool.Errorf("Error: bad MCP response: " + err.Error()), nil
			}
			text := renderMCPContent(res.Content)
			if len(text) > mcpMaxRPCBytes {
				text = text[:mcpMaxRPCBytes]
			}
			// Consistent with built-in/custom tools: oversized output goes through Capture —
			// truncated at the session's MaxOutputChars (default 30000), and when
			// ToolOutputDir is configured the full output spills to disk leaving only the
			// head + pointer, so a large MCP result does not flood the context whole.
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

// Call invokes one tool and returns the concatenated text of its content blocks
// (ScopeSentry answers with a single JSON text block). Unlike the CoreTool wrapper
// from Tools(), this bypasses the agent permission (AskUser) layer — it is meant
// for backend batch jobs (e.g. asset sync) that call MCP tools programmatically.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []mcpContentBlock `json:"content"`
		IsError bool              `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	text := renderMCPContent(res.Content)
	if res.IsError {
		return text, fmt.Errorf("mcp tool %q error: %s", tool, text)
	}
	return text, nil
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec). Servers that don't track sessions simply ignore it.
func (c *Client) Close() error {
	return c.closeClient(true)
}

// Revoke withdraws the client immediately without sending a credential-bearing
// DELETE: it stops active SSE streams/reconnects, cancels in-flight Streamable
// HTTP requests, and rejects subsequent calls. Safe to call multiple times or
// concurrently with Close.
func (c *Client) Revoke() error {
	return c.closeClient(false)
}

func (c *Client) closeClient(sendSessionDelete bool) error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.closeCancel != nil {
		c.closeCancel()
	}
	if c.legacySSE {
		if c.streamCancel != nil {
			c.streamCancel()
		}
		c.mu.Lock()
		body := c.streamBody
		c.streamBody = nil
		c.mu.Unlock()
		if body != nil {
			_ = body.Close()
		}
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		}
		return nil
	}
	if !sendSessionDelete {
		return nil
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	// Session cleanup gets its own short deadline: a hung DELETE must not
	// outlive the caller's intent to close (probe timeouts, assembly cleanup).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Mcp-Session-Id", sid)
	applyHeaders(req, c.headers)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	// Tell the server when a request is abandoned: without it a cancelled
	// tools/call keeps running remotely. Best effort, bounded, never blocks the
	// caller's return. MCP prohibits cancelling "initialize".
	watchCtx := ctx
	if method != "initialize" {
		if c.requestTimeout > 0 {
			var timeoutCancel context.CancelFunc
			watchCtx, timeoutCancel = context.WithTimeout(ctx, c.requestTimeout)
			defer timeoutCancel()
		} else if !c.legacySSE && c.http != nil && c.http.Timeout > 0 {
			var timeoutCancel context.CancelFunc
			watchCtx, timeoutCancel = context.WithTimeout(ctx, c.http.Timeout)
			defer timeoutCancel()
		}
		sendCancelled := func() {
			if c.closed.Load() {
				return
			}
			nctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = c.notify(nctx, "notifications/cancelled", map[string]any{"requestId": id, "reason": "client cancelled the request"})
		}
		stopCancel := context.AfterFunc(watchCtx, sendCancelled)
		defer func() {
			if stopCancel() && watchCtx.Err() != nil && !c.closed.Load() {
				go sendCancelled()
			}
		}()
	}
	resp, err := c.roundTrip(watchCtx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, true)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("mcp: empty response for %s", method)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	_, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, false)
	return err
}

// roundTrip POSTs one JSON-RPC frame. When expectResp is false (a notification) the
// server replies 202 Accepted with no body. Otherwise the reply is parsed from JSON
// or from an SSE stream, whichever the server chose.
func (c *Client) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	if c.closed.Load() {
		return nil, errors.New("mcp client closed")
	}
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	reqCtx := ctx
	if c.closeCtx != nil {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(c.closeCtx, cancel)
		defer stop()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	c.mu.Lock()
	sid := c.sessionID
	initialized, version := c.initialized, c.protocol
	c.mu.Unlock()
	if initialized && version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	applyHeaders(req, c.headers)
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Capture the session id the server assigns on initialize.
	if sid == "" {
		if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil // notification — no JSON-RPC body to parse
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return parseSSEWithHandler(resp.Body, body.ID, func(id json.RawMessage, method string) {
			c.handleServerMessage(id, method, false)
		})
	}
	return decodeRPC(resp.Body)
}

// handleServerMessage answers server-initiated traffic seen in a response
// stream: a ping request gets an empty result; tools/list_changed invalidates
// the cached tool list (picked up by the next Tools call); everything else is
// ignored. legacy selects the SSE message endpoint for replies.
func (c *Client) handleServerMessage(id json.RawMessage, method string, legacy bool) {
	switch method {
	case "ping":
		// The spec's RequestId is a string or a number, zero included; a
		// missing or null id is the only case with nothing to answer.
		if v, ok := serverRequestID(id); ok {
			c.replyToServer(v, legacy)
		}
	case "notifications/tools/list_changed":
		c.toolsDirty.Store(true)
	}
}

// serverRequestID validates a server RequestId (a string or a number, zero
// included) and returns it as raw JSON so a reply echoes the exact value: a
// numeric id must not be rounded through float64.
func serverRequestID(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	switch v.(type) {
	case string, json.Number:
		return trimmed, true
	}
	return nil, false
}

// replyToServer posts the empty JSON-RPC result for a server request (ping).
// It never takes the legacy call lock: the reader may be answering a ping while
// a call is waiting for the server's response. The POST runs asynchronously
// with bounded concurrency, so a slow reply cannot stall the reader that also
// dispatches call responses.
func (c *Client) replyToServer(id any, legacy bool) {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
	if err != nil {
		return
	}
	if c.replySem == nil {
		return
	}
	select {
	case c.replySem <- struct{}{}:
	default:
		return // reply backlog: the ping answer is dropped rather than blocking
	}
	target := c.url
	if legacy {
		target = c.messageURL
	}
	go func() {
		defer func() { <-c.replySem }()
		baseCtx := context.Background()
		if !legacy && c.closeCtx != nil {
			baseCtx = c.closeCtx
		}
		ctx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
		defer cancel()
		if legacy && c.streamCtx != nil {
			// A reply belongs to the stream that asked for it: closing the
			// stream cancels the POST instead of letting it outlive the reader.
			stop := context.AfterFunc(c.streamCtx, cancel)
			defer stop()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if !legacy {
			// Streamable HTTP requires every client POST, including a JSON-RPC
			// reply, to accept both media types; a strict server answers 406
			// otherwise. The legacy SSE branch keeps its single type.
			req.Header.Set("Accept", "application/json, text/event-stream")
			// The Streamable HTTP server associates the reply with its session: a
			// ping answer without these headers may be rejected as unknown.
			c.mu.Lock()
			sid, version := c.sessionID, c.protocol
			c.mu.Unlock()
			if sid != "" {
				req.Header.Set("Mcp-Session-Id", sid)
			}
			if version != "" {
				req.Header.Set("MCP-Protocol-Version", version)
			}
		}
		applyHeaders(req, c.headers)
		if resp, err := c.http.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
}

// decodeRPC reads one JSON-RPC response, refusing a body larger than
// mcpMaxRPCBytes so a remote server cannot force an unbounded allocation.
func decodeRPC(r io.Reader) (*rpcResponse, error) {
	data, err := io.ReadAll(io.LimitReader(r, mcpMaxRPCBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: read json response: %w", err)
	}
	if len(data) > mcpMaxRPCBytes {
		return nil, fmt.Errorf("mcp: json response exceeds %d bytes", mcpMaxRPCBytes)
	}
	var out rpcResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

// registerPending admits and registers one legacy call atomically with the
// stream reader's admission close and pending sweep: holding pendingMu across
// the check and the registration means a call either registers in time to be
// failed by the sweep, or is refused as reconnecting.
func (c *Client) registerPending(ctx context.Context, id int) (chan *rpcResponse, string, error) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if !c.streamAccepting.Load() && !isLegacyInitCall(ctx) {
		return nil, "", errors.New("mcp sse stream reconnecting")
	}
	c.mu.Lock()
	messageURL := c.messageURL
	c.mu.Unlock()
	ch := make(chan *rpcResponse, 1)
	c.pending[id] = ch
	return ch, messageURL, nil
}

// legacyRoundTrip posts to the endpoint announced by GET /sse. The HTTP POST
// only acknowledges receipt; the JSON-RPC response arrives on the SSE stream.
// Calls run concurrently: the pending map is keyed by request id and the stream
// reader dispatches each response to its own call.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	select {
	case <-c.streamDone:
		select {
		case err := <-c.streamErr:
			return nil, fmt.Errorf("mcp sse stream: %w", err)
		default:
			return nil, errors.New("mcp sse stream closed")
		}
	default:
	}
	if !c.streamAccepting.Load() && !isLegacyInitCall(ctx) {
		return nil, errors.New("mcp sse stream reconnecting")
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	var messageURL string
	if expectResp {
		// Register and capture the endpoint under the lock the stream reader
		// takes to close admission and fail pending calls: a call cannot pass
		// admission and then POST to a replacement generation's endpoint.
		var rerr error
		if responseCh, messageURL, rerr = c.registerPending(ctx, body.ID); rerr != nil {
			return nil, rerr
		}
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	postCtx, postCancel := context.WithCancel(ctx)
	defer postCancel()
	if c.requestTimeout > 0 {
		var timeoutCancel context.CancelFunc
		postCtx, timeoutCancel = context.WithTimeout(postCtx, c.requestTimeout)
		defer timeoutCancel()
	}
	if c.streamCtx != nil {
		stopPost := context.AfterFunc(c.streamCtx, postCancel)
		defer stopPost()
	}
	if !expectResp {
		c.mu.Lock()
		messageURL = c.messageURL
		c.mu.Unlock()
	}
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, messageURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyHeaders(req, c.headers)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case err := <-c.streamErr:
		select {
		case response := <-responseCh:
			return response, nil
		default:
		}
		return nil, fmt.Errorf("mcp sse stream: %w", err)
	case <-c.streamDone:
		select {
		case response := <-responseCh:
			return response, nil
		default:
		}
		select {
		case err := <-c.streamErr:
			return nil, fmt.Errorf("mcp sse stream: %w", err)
		default:
			return nil, errors.New("mcp sse stream closed")
		}
	case <-postCtx.Done():
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.streamCtx != nil && c.streamCtx.Err() != nil {
			select {
			case err := <-c.streamErr:
				return nil, fmt.Errorf("mcp sse stream: %w", err)
			default:
				return nil, errors.New("mcp sse stream closed")
			}
		}
		return nil, postCtx.Err()
	}
}

// parseSSE reads an SSE stream and returns the first data frame that is a JSON-RPC
// response matching wantID (server-to-client requests/notifications are skipped).
func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	return parseSSEWithHandler(r, wantID, nil)
}

// parseSSEWithHandler is parseSSE with a hook for server-initiated frames
// (requests such as ping, notifications such as tools/list_changed), which are
// handled and skipped rather than mistaken for the wanted response.
func parseSSEWithHandler(r io.Reader, wantID int, onServer func(id json.RawMessage, method string)) (*rpcResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var dataBuf strings.Builder
	flush := func() (*rpcResponse, bool) {
		if dataBuf.Len() == 0 {
			return nil, false
		}
		payload := dataBuf.String()
		dataBuf.Reset()
		var frame struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal([]byte(payload), &frame); err != nil {
			return nil, false
		}
		if frame.Method != "" {
			// A server request's id is a RequestId (string or number, zero
			// included), not one of our pending ids.
			if onServer != nil {
				onServer(frame.ID, frame.Method)
			}
			return nil, false
		}
		var resp rpcResponse
		if err := json.Unmarshal([]byte(payload), &resp); err != nil || resp.ID != wantID {
			return nil, false
		}
		return &resp, true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" { // event boundary
			if resp, ok := flush(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataBuf.WriteString(strings.TrimSpace(line[len("data:"):]))
			if dataBuf.Len() > mcpMaxRPCBytes {
				return nil, fmt.Errorf("mcp: sse payload exceeds %d bytes", mcpMaxRPCBytes)
			}
		}
	}
	if resp, ok := flush(); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mcp: no matching response in event stream")
}

// readSnippet returns the start of an error response body, quoted: the body is
// remote input and ends up in log lines and the health status, where a raw CR
// or LF would let the server forge a line.
func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strconv.Quote(strings.TrimSpace(string(b)))
}
