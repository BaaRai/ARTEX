// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
//
// Resource bounds (every read from a remote server is bounded):
//   - a decoded JSON-RPC body, and the data of one whole SSE event, are at most
//     maxMessageBytes (8 MiB); one SSE line is at most maxLineBytes (8 MiB, so a single
//     data line can carry a whole event); the legacy endpoint announcement is at most
//     maxEndpointBytes (8 KiB). Exactly the limit is accepted, one byte more is refused.
//   - Streamable HTTP requests are bounded by the per-server timeout_seconds (default
//     120s, 0 = default), which includes reading the body. Legacy SSE setup (GET, endpoint,
//     initialize handshake) and every later request are bounded by the same timeout; only
//     the established GET stream itself is long-lived. Servers with minutes-long tools raise
//     timeout_seconds per server.
//   - cancelling the connect context, Close, or a terminal stream error stops the reader
//     goroutine, closes the socket and fails every waiting call.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"

	"github.com/mkilijanek/artex/useragent"
)

const protocolVersion = "2025-06-18"
const legacySSEProtocolVersion = "2024-11-05"

const defaultTimeout = 120 * time.Second

// supportedVersions are the protocol revisions this client implements for the tools subset
// (initialize, tools/list, tools/call), newest first. A server must select one of them in its
// initialize result; anything else is refused before notifications/initialized is sent.
var supportedVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

func versionSupported(v string) bool {
	for _, s := range supportedVersions {
		if s == v {
			return true
		}
	}
	return false
}

// Protocol-owned HTTP headers are set after the configured ones, so a configured header of the
// same name (any case) can never replace the negotiated version, the session, or the framing.
const (
	hdrContentType = "Content-Type"
	hdrAccept      = "Accept"
	hdrVersion     = "MCP-Protocol-Version"
	hdrSession     = "Mcp-Session-Id"
)

const cleanupTimeout = 5 * time.Second

// Byte budgets, variables only so tests can exercise the boundary with small values.
var (
	maxMessageBytes  = 8 << 20
	maxLineBytes     = 8 << 20
	maxEndpointBytes = 8 << 10
)

var errStreamClosed = errors.New("stream closed")

func timeoutFor(seconds int) time.Duration {
	if seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return defaultTimeout
}

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`

	// modern marks a 2026-07-28 request; hdrs are its extra mirrored headers (Mcp-Name, Mcp-Param-*).
	modern bool              `json:"-"`
	hdrs   map[string]string `json:"-"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

// envelope is a decoded JSON-RPC message with field presence preserved, so a response can be
// validated strictly (version, id, exactly one of result/error) on every transport path.
type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  json.RawMessage `json:"method"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

func decodeEnvelope(payload []byte) (*envelope, error) {
	var e envelope
	if err := json.Unmarshal(payload, &e); err != nil {
		return nil, fmt.Errorf("mcp: malformed JSON-RPC message: %w", err)
	}
	return &e, nil
}

// isServerMessage reports a server-to-client request or notification (it carries a method).
func (e *envelope) isServerMessage() bool { return len(e.Method) > 0 }

// numericID returns the integer id; ok is false when it is absent, null, a string or not an integer.
func (e *envelope) numericID() (int, bool) {
	if len(e.ID) == 0 || string(e.ID) == "null" {
		return 0, false
	}
	var id int
	if err := json.Unmarshal(e.ID, &id); err != nil {
		return 0, false
	}
	return id, true
}

// numericIDOrString reports whether the message carries a (non-null) id, i.e. is a request.
func (e *envelope) numericIDOrString() (string, bool) {
	if !present(e.ID) {
		return "", false
	}
	return string(e.ID), true
}

func present(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }

// response validates the envelope as the reply to request wantID: jsonrpc "2.0", the same
// numeric id, and exactly one of result and error.
func (e *envelope) response(wantID int) (*rpcResponse, error) {
	if e.JSONRPC != "2.0" {
		return nil, fmt.Errorf("mcp: invalid JSON-RPC response: jsonrpc is %q, want \"2.0\"", e.JSONRPC)
	}
	id, ok := e.numericID()
	if !ok {
		return nil, fmt.Errorf("mcp: invalid JSON-RPC response: missing or non-numeric id (request %d)%s", wantID, e.errorHint())
	}
	if id != wantID {
		return nil, fmt.Errorf("mcp: JSON-RPC response id %d does not match request id %d", id, wantID)
	}
	hasResult, hasError := present(e.Result), present(e.Error)
	switch {
	case hasResult && hasError:
		return nil, fmt.Errorf("mcp: invalid JSON-RPC response: both result and error are set")
	case !hasResult && !hasError:
		return nil, fmt.Errorf("mcp: invalid JSON-RPC response: neither result nor error is set")
	}
	out := &rpcResponse{JSONRPC: e.JSONRPC, ID: id}
	if hasError {
		var re rpcError
		if err := json.Unmarshal(e.Error, &re); err != nil {
			return nil, fmt.Errorf("mcp: invalid JSON-RPC error object: %w", err)
		}
		out.Error = &re
		return out, nil
	}
	out.Result = e.Result
	return out, nil
}

func (e *envelope) errorHint() string {
	if !present(e.Error) {
		return ""
	}
	var re rpcError
	if json.Unmarshal(e.Error, &re) != nil || re.Message == "" {
		return ""
	}
	return ": server reported " + re.Error()
}

// rpcResult is what the legacy reader hands to a waiting call.
type rpcResult struct {
	resp *rpcResponse
	err  error
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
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

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE     bool
	messageURL    string
	streamBody    io.ReadCloser
	streamCancel  context.CancelFunc
	streamDone    chan struct{}
	legacyMu      sync.Mutex
	pendingMu     sync.Mutex
	pending       map[int]chan rpcResult
	streamEnded   chan struct{} // closed when the legacy reader exits
	streamErr     error         // terminal reader error, valid once streamEnded is closed
	closeOnce     sync.Once
	outputSchemas map[string]map[string]any // tool -> advertised outputSchema, from the last Tools()
	timeout       time.Duration
	protocol      string

	// era is ProfileLegacy or ProfileModern once the handshake settled it (Streamable HTTP).
	era          string
	headerParams map[string][]headerParam // modern: tool -> x-mcp-header annotations
	listTTL      time.Duration            // modern: ttlMs of the last tools/list (0 = none given)
	listAt       time.Time                // modern: when that list was fetched
	listScope    string                   // modern: cacheScope of the last tools/list ("" if none)
}

// setUserAgent sets the ARTEX User-Agent for this request when the switch resolves one. It runs
// before the configured headers are applied, so a User-Agent in them (any case) replaces it.
func setUserAgent(req *http.Request) {
	if ua := useragent.For("MCP"); ua != "" {
		req.Header.Set("User-Agent", useragent.HeaderValue(ua))
	}
}

// origin is the (scheme, host, effective port) triple credentials are bound to.
type origin struct{ scheme, host, port string }

func originOf(raw string) (origin, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return origin{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return origin{}, fmt.Errorf("mcp: URL must be absolute http(s) with a host")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return origin{scheme, strings.ToLower(u.Hostname()), port}, nil
}

// checkSameOrigin fails unless target has the same scheme, host and effective port as
// base. A different scheme also covers an https -> http downgrade.
func checkSameOrigin(base, target string) error {
	b, err := originOf(base)
	if err != nil {
		return err
	}
	t, err := originOf(target)
	if err != nil {
		return err
	}
	if b != t {
		return fmt.Errorf("mcp: refusing to send credentials to %s://%s:%s, which differs from the configured %s://%s:%s",
			t.scheme, t.host, t.port, b.scheme, b.host, b.port)
	}
	return nil
}

// newHTTPClient builds the client for one MCP server. Every redirect hop is checked
// against the configured origin before it is followed, so the configured headers (any
// name, not just Authorization) never reach another host, port or a downgraded scheme.
func newHTTPClient(base string, timeout time.Duration, insecure bool) (*http.Client, error) {
	if _, err := originOf(base); err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: timeout}
	if insecure {
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("mcp: stopped after 10 redirects")
		}
		return checkSameOrigin(base, req.URL.String())
	}
	return hc, nil
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	return out, nil
}

// New connects to a remote MCP endpoint and performs the initialize handshake.
// headers are sent on every request (Authorization, custom API keys, …).
// When insecure is true, TLS certificate verification is skipped so servers that
// present a self-signed certificate can still be reached (issue #108).
// timeoutSeconds bounds each request (handshake, tools/list, one tools/call); 0
// falls back to the 120s default. Analysis servers with minutes-long tool calls
// raise it per server.
func New(ctx context.Context, server, url string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	return NewWithProfile(ctx, server, url, headers, insecure, timeoutSeconds, ProfileAuto)
}

// NewWithProfile is New with an explicit protocol profile: ProfileAuto (probe with the harmless
// server/discover, fall back to the legacy handshake only for a server that does not answer like
// a modern one), ProfileLegacy (initialize only) or ProfileModern (2026-07-28 only).
func NewWithProfile(ctx context.Context, server, url string, headers map[string]string, insecure bool, timeoutSeconds int, profile string) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	timeout := timeoutFor(timeoutSeconds)
	hc, err := newHTTPClient(url, timeout, insecure)
	if err != nil {
		return nil, err
	}
	c := &Client{
		server:   server,
		url:      url,
		headers:  cleanHeaders,
		http:     hc,
		protocol: protocolVersion,
		timeout:  timeout,
	}
	hctx, hcancel := context.WithTimeout(ctx, timeout)
	defer hcancel()
	if err := c.connect(hctx, profile); err != nil {
		_ = c.Close() // release a session the server may already have assigned
		return nil, err
	}
	return c, nil
}

// NewSSE is NewSSETimeout with the default 120s timeout.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	return NewSSETimeout(ctx, server, sseURL, headers, insecure, 0)
}

// NewSSETimeout connects to the legacy MCP SSE transport: a long-lived GET /sse
// announces a per-session POST /message endpoint, while JSON-RPC responses are
// delivered asynchronously as SSE message events. Setup (GET, endpoint receipt and the
// initialize handshake) is bounded by ctx and the per-server timeout; the established
// stream outlives ctx and is released by Close or a terminal stream error.
// timeoutSeconds bounds setup and every later request; 0 falls back to 120s.
func NewSSETimeout(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	timeout := timeoutFor(timeoutSeconds)
	// the SSE stream is intentionally long-lived, so no client timeout.
	hc, err := newHTTPClient(sseURL, 0, insecure)
	if err != nil {
		return nil, err
	}
	// The stream must outlive the connect ctx once established, so it has its own context;
	// until the handshake completes it is tied to the (deadline-bounded) setup context.
	streamCtx, cancel := context.WithCancel(context.Background())
	setupCtx, setupCancel := context.WithTimeout(ctx, timeout)
	defer setupCancel()
	stopSetupWatch := context.AfterFunc(setupCtx, cancel)
	defer stopSetupWatch()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	setUserAgent(req)
	for k, v := range cleanHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set(hdrAccept, "text/event-stream")
	resp, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, sseURL)
	if err == nil {
		// The server-advertised endpoint receives the configured credential headers, so
		// it must stay on the configured origin.
		err = checkSameOrigin(sseURL, endpoint)
	}
	if err != nil {
		resp.Body.Close()
		cancel()
		return nil, err
	}
	c := &Client{
		server:       server,
		url:          sseURL,
		headers:      cleanHeaders,
		http:         hc,
		legacySSE:    true,
		messageURL:   endpoint,
		streamBody:   resp.Body,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		pending:      make(map[int]chan rpcResult),
		streamEnded:  make(chan struct{}),
		timeout:      timeout,
		protocol:     legacySSEProtocolVersion,
	}
	go c.readLegacySSE(reader)
	if err := c.initialize(setupCtx); err != nil {
		_ = c.Close()
		return nil, err
	}
	// Handshake done: the stream is now independent of the connect context.
	stopSetupWatch()
	return c, nil
}

var errLineTooLong = errors.New("mcp sse: line exceeds the size limit")

// readBoundedLine reads one line (without its terminator) of at most max bytes.
func readBoundedLine(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > max+2 { // allow for "\r\n"
			return "", errLineTooLong
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				break
			}
			return "", err
		}
		break
	}
	line := strings.TrimRight(string(buf), "\r\n")
	if len(line) > max {
		return "", errLineTooLong
	}
	return line, nil
}

// readSSEEvent returns the data of the next event that has data: data lines are joined with
// "\n", comments and other fields are ignored. Lines are bounded by maxLine and the whole
// event data by maxMessageBytes. A trailing event without a blank line before EOF is
// delivered; the next call then reports the EOF.
func readSSEEvent(r *bufio.Reader, maxLine int) (string, error) {
	var data strings.Builder
	have := false
	for {
		line, err := readBoundedLine(r, maxLine)
		if err != nil {
			if err == io.EOF && have {
				return data.String(), nil
			}
			return "", err
		}
		if line == "" {
			if have {
				return data.String(), nil
			}
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		v := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
		add := len(v)
		if have {
			add++
		}
		if data.Len()+add > maxMessageBytes {
			return "", fmt.Errorf("mcp sse: event exceeds %d bytes", maxMessageBytes)
		}
		if have {
			data.WriteByte('\n')
		}
		data.WriteString(v)
		have = true
	}
}

func readSSEEndpoint(r *bufio.Reader, base string) (string, error) {
	for {
		line, err := readBoundedLine(r, maxEndpointBytes)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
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
		if !u.IsAbs() {
			b, err := url.Parse(base)
			if err != nil {
				return "", err
			}
			candidate = b.ResolveReference(u).String()
		}
		return candidate, nil
	}
}

// readLegacySSE delivers responses to waiting calls until the stream ends. Whatever ends it
// (EOF, error, oversized event, Close) records the reason, closes the socket and wakes every
// waiter.
func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	defer func() {
		c.streamCancel()
		_ = c.streamBody.Close()
		close(c.streamEnded)
	}()
	for {
		payload, err := readSSEEvent(r, maxLineBytes)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				err = errStreamClosed
			}
			c.streamErr = err
			return
		}
		env, err := decodeEnvelope([]byte(payload))
		if err != nil || env.isServerMessage() {
			continue // not correlatable, or a server-to-client message
		}
		id, ok := env.numericID()
		if !ok || id == 0 {
			continue
		}
		c.pendingMu.Lock()
		ch := c.pending[id]
		delete(c.pending, id)
		c.pendingMu.Unlock()
		if ch != nil {
			resp, verr := env.response(id)
			ch <- rpcResult{resp: resp, err: verr}
		}
	}
}

// initialize performs the lifecycle handshake. The server's selected protocol version and its
// capabilities are validated before notifications/initialized is sent; the negotiated version
// is then used for every later HTTP request (and the session cleanup).
func (c *Client) initialize(ctx context.Context) error {
	c.mu.Lock()
	offered := c.protocol
	c.mu.Unlock()
	if offered == "" {
		offered = protocolVersion
	}
	raw, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": offered,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
	})
	if err != nil {
		return err
	}
	version, err := validateInitializeResult(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.protocol = version
	c.mu.Unlock()
	return c.notify(ctx, "notifications/initialized", map[string]any{})
}

// validateInitializeResult returns the server-selected protocol version after checking it is one
// this client implements and that the server advertises the tools capability.
func validateInitializeResult(raw json.RawMessage) (string, error) {
	var res struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("mcp: invalid initialize result: %w", err)
	}
	if res.ProtocolVersion == "" {
		return "", errors.New("mcp: invalid initialize result: protocolVersion is missing")
	}
	if !versionSupported(res.ProtocolVersion) {
		return "", fmt.Errorf("mcp: server selected protocol version %q, which this client does not support (supported: %s); upgrade or reconfigure the server",
			res.ProtocolVersion, strings.Join(supportedVersions, ", "))
	}
	if !present(res.Capabilities["tools"]) {
		return "", errors.New("mcp: server did not advertise the tools capability in its initialize result, so it cannot serve tools/list or tools/call")
	}
	return res.ProtocolVersion, nil
}

// Discovery bounds for tools/list paging (variables only so tests can use small values).
var (
	maxToolPages   = 100
	maxToolEntries = 5000
	maxCursorBytes = 4096
)

// Tools lists every page of the server's tools and adapts them to CoreTools. The catalog is
// all-or-nothing: it is returned only after every page validated (opaque nextCursor followed
// to completion, pages, entries and total time bounded, repeated cursors and duplicate tool
// names rejected). On any failure the error is returned and no partial catalog, so callers keep
// their previous complete snapshot and can surface the refresh error.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.listBudget())
	defer cancel()
	var all []remoteTool
	names := map[string]bool{}
	seenCursors := map[string]bool{}
	cursor, haveCursor := "", false
	modernList := c.isModern()
	var ttl time.Duration
	scope := ""
	for page := 1; ; page++ {
		if page > maxToolPages {
			return nil, fmt.Errorf("mcp: tools/list has more than %d pages", maxToolPages)
		}
		params := map[string]any{}
		if haveCursor {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, fmt.Errorf("mcp: tools/list page %d: %w", page, err)
		}
		var res struct {
			Tools      []remoteTool    `json:"tools"`
			NextCursor json.RawMessage `json:"nextCursor"`
			TTLMs      *int64          `json:"ttlMs"`
			CacheScope string          `json:"cacheScope"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("mcp: tools/list page %d: invalid result: %w", page, err)
		}
		if res.TTLMs != nil && *res.TTLMs >= 0 {
			if d := time.Duration(*res.TTLMs) * time.Millisecond; ttl == 0 || d < ttl {
				ttl = d // the shortest freshness of any page governs the whole catalog
			}
		}
		if res.CacheScope == "private" || scope == "" {
			scope = res.CacheScope
		}
		for _, rt := range res.Tools {
			if rt.Name == "" {
				return nil, fmt.Errorf("mcp: tools/list page %d: tool without a name", page)
			}
			if names[rt.Name] {
				return nil, fmt.Errorf("mcp: tools/list page %d: duplicate tool name %q", page, rt.Name)
			}
			if len(all) >= maxToolEntries {
				return nil, fmt.Errorf("mcp: tools/list has more than %d tools", maxToolEntries)
			}
			names[rt.Name] = true
			all = append(all, rt)
		}
		next, more := "", false
		if present(res.NextCursor) {
			if err := json.Unmarshal(res.NextCursor, &next); err != nil {
				return nil, fmt.Errorf("mcp: tools/list page %d: nextCursor is not a string", page)
			}
			// In 2026-07-28 an empty string is a valid cursor and only an absent/null nextCursor
			// ends the list; before it, an empty cursor meant the end.
			more = next != "" || modernList
		}
		if !more {
			break // last page
		}
		if len(next) > maxCursorBytes {
			return nil, fmt.Errorf("mcp: tools/list page %d: nextCursor exceeds %d bytes", page, maxCursorBytes)
		}
		if seenCursors[next] || (haveCursor && next == cursor) {
			return nil, fmt.Errorf("mcp: tools/list page %d: server repeated a cursor", page)
		}
		seenCursors[next] = true
		cursor, haveCursor = next, true
	}
	var hparams map[string][]headerParam
	if c.isModern() {
		all, hparams = c.filterModernTools(all)
	}
	out := make([]actool.CoreTool, 0, len(all))
	schemas := map[string]map[string]any{}
	for _, rt := range all {
		out = append(out, c.wrap(rt))
		if rt.OutputSchema != nil {
			schemas[rt.Name] = rt.OutputSchema
		}
	}
	c.mu.Lock()
	c.outputSchemas = schemas
	c.headerParams = hparams
	c.listTTL, c.listAt, c.listScope = ttl, time.Now(), scope
	c.mu.Unlock()
	return out, nil
}

// listBudget is the total time allowed for one full tools/list discovery.
func (c *Client) listBudget() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return defaultTimeout
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	// OutputSchema, when advertised, is what a result's structuredContent is validated against.
	OutputSchema map[string]any `json:"outputSchema"`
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
			// Malformed input is refused before anything is sent to the remote tool.
			args, err := outboundArguments(in)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			raw, err := c.callTool(ctx, rt.Name, args)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			c.mu.Lock()
			outSchema, known := c.outputSchemas[rt.Name]
			c.mu.Unlock()
			if !known {
				outSchema = rt.OutputSchema
			}
			res, err := decodeResult(raw, outSchema)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			text := res.agentText()
			if text == "" {
				return actool.Result{IsError: res.IsError}, nil
			}
			// Consistent with built-in/custom tools: oversized output goes through Capture —
			// truncated at the session's MaxOutputChars (default 30000), and when
			// ToolOutputDir is configured the full output spills to disk leaving only the
			// head + pointer, so a large MCP result does not flood the context whole.
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

// Call invokes one tool and returns its text (ScopeSentry answers with a single JSON text
// block): the concatenated text blocks, or, when there are none, the compact structuredContent
// JSON. A result with only unsupported content is an error, not an empty success; isError
// becomes an error carrying the text. Unlike the CoreTool wrapper from Tools(), this bypasses
// the agent permission (AskUser) layer - it is meant for backend batch jobs (e.g. asset sync)
// that call MCP tools programmatically. Use CallResult for the full decoded result.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	res, err := c.CallResult(ctx, tool, args)
	if err != nil {
		return "", err
	}
	text, terr := res.callText()
	if res.IsError {
		if text == "" {
			text = strings.Join(res.Segments, "\n")
		}
		return text, fmt.Errorf("mcp tool %q error: %s", tool, text)
	}
	if terr != nil {
		return "", terr
	}
	return text, nil
}

// CallResult invokes one tool and returns the decoded result (see Result). args must marshal to
// a JSON object (nil means none); structuredContent is validated against the outputSchema the
// last successful Tools() advertised for the tool, if any. An isError result is returned with
// IsError set, not as an error.
func (c *Client) CallResult(ctx context.Context, tool string, args any) (*Result, error) {
	data, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("mcp: encode arguments: %w", err)
	}
	arguments, err := outboundArguments(data)
	if err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	raw, err := c.callTool(ctx, tool, arguments)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	schema := c.outputSchemas[tool]
	c.mu.Unlock()
	return decodeResult(raw, schema)
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec). Servers that don't track sessions simply ignore it.
func (c *Client) Close() error {
	if c.legacySSE {
		c.closeOnce.Do(func() {
			c.streamCancel()
			_ = c.streamBody.Close()
		})
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		}
		return nil
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid == "" || c.isModern() { // sessions and their cleanup are a legacy-era mechanism
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return nil
	}
	setUserAgent(req)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set(hdrVersion, c.negotiatedVersion())
	req.Header.Set(hdrSession, sid)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if c.isModern() {
		return c.rpc(ctx, method, withMeta(params), true, nil)
	}
	return c.rpc(ctx, method, params, false, nil)
}

// rpc sends one request and returns its validated result. modern selects the 2026-07-28 framing
// (headers mirrored from the body, no session); params must then already carry _meta.
func (c *Client) rpc(ctx context.Context, method string, params any, modern bool, hdrs map[string]string) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	resp, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params, modern: modern, hdrs: hdrs}, true)
	if err != nil {
		if modern {
			err = decorateModernError(err)
		}
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("mcp: empty response for %s", method)
	}
	if resp.Error != nil {
		if modern {
			return nil, decorateModernError(resp.Error)
		}
		return nil, resp.Error
	}
	if modern {
		if err := checkResultType(resp.Result); err != nil {
			return nil, err
		}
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
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	setUserAgent(req)
	for k, v := range c.headers {
		if body.modern && strings.HasPrefix(strings.ToLower(k), "mcp-") {
			continue // the mirrored protocol headers must match the body, never a configured value
		}
		req.Header.Set(k, v)
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	req.Header.Set(hdrContentType, "application/json")
	req.Header.Set(hdrAccept, "application/json, text/event-stream")
	if body.modern {
		sid = "" // modern is stateless: no session id is sent or kept
		req.Header.Set(hdrVersion, modernVersion)
		req.Header.Set(hdrMethod, body.Method)
		for k, v := range body.hdrs {
			req.Header.Set(k, v)
		}
	} else {
		req.Header.Set(hdrVersion, c.negotiatedVersion())
	}
	req.Header.Del(hdrSession)
	if sid != "" {
		req.Header.Set(hdrSession, sid)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Capture the session id the server assigns on initialize.
	if sid == "" && !body.modern {
		if got := resp.Header.Get(hdrSession); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, newHTTPStatusError(resp.StatusCode, b)
	}
	if !expectResp {
		return nil, nil // notification — no JSON-RPC body to parse
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return parseSSE(resp.Body, body.ID, body.modern)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxMessageBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: read json response: %w", err)
	}
	if len(raw) > maxMessageBytes {
		return nil, fmt.Errorf("mcp: json response exceeds %d bytes", maxMessageBytes)
	}
	env, err := decodeEnvelope(raw)
	if err != nil {
		return nil, err
	}
	return env.response(body.ID)
}

// legacyRoundTrip posts to the endpoint announced by GET /sse. The HTTP POST
// only acknowledges receipt; the JSON-RPC response arrives on the SSE stream.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	// Serializing calls keeps the first implementation deterministic while the
	// shared SSE reader still handles asynchronous delivery.
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	select {
	case <-c.streamEnded:
		return nil, fmt.Errorf("mcp sse stream: %w", c.streamErr)
	default:
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan rpcResult
	if expectResp {
		responseCh = make(chan rpcResult, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	setUserAgent(req)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set(hdrContentType, "application/json")
	req.Header.Set(hdrAccept, "application/json")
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
	case r := <-responseCh:
		return r.resp, r.err
	case <-c.streamEnded:
		return nil, fmt.Errorf("mcp sse stream: %w", c.streamErr)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// parseSSE reads an SSE stream and returns the validated JSON-RPC response to wantID
// (server-to-client requests/notifications are skipped; a malformed or mismatched response is an error). Lines and
// events are bounded; the overall read is bounded by the HTTP client timeout.
func parseSSE(r io.Reader, wantID int, modern bool) (*rpcResponse, error) {
	br := bufio.NewReader(r)
	for {
		payload, err := readSSEEvent(br, maxLineBytes)
		if err != nil {
			if err == io.EOF {
				return nil, fmt.Errorf("mcp: no matching response in event stream")
			}
			return nil, err
		}
		env, err := decodeEnvelope([]byte(payload))
		if err != nil {
			return nil, err
		}
		if env.isServerMessage() {
			if _, isRequest := env.numericIDOrString(); isRequest && modern {
				// 2026-07-28 servers MUST NOT send requests on a response stream; one that does wants an
				// answer this client (which advertises no capability) cannot give: fail now. Legacy
				// servers may send requests such as ping on the stream; those are skipped as before.
				return nil, fmt.Errorf("mcp: the server sent a request (%s) that this client does not support", truncate(strings.Trim(string(env.Method), `"`), 60))
			}
			continue // a notification
		}
		return env.response(wantID)
	}
}

func (c *Client) negotiatedVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.protocol == "" {
		return protocolVersion
	}
	return c.protocol
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strings.TrimSpace(string(b))
}
