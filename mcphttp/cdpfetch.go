package mcphttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// This file routes remote MCP HTTP traffic through a real headless Chromium over
// the Chrome DevTools Protocol, so every request leaves with Chromium's own TLS
// ClientHello + HTTP/2 SETTINGS/header ordering instead of Go's. Chromium rides
// the global egress proxy (Tor) via --proxy-server, exactly like the browser MCP.
//
// A single Chromium instance is shared and (re)started when the proxy changes.
// If Chromium cannot be launched, the round tripper falls back to the uTLS Go
// transport so MCP discovery never hard-fails.

const (
	cdpPort      = 9333
	cdpChromeEnv = "ARTEX_CDP_CHROME"
	cdpUserDir   = "/tmp/artex-cdp-chromium"
	// A real (non-Headless) Chrome UA: --headless=new otherwise advertises
	// "HeadlessChrome" in the User-Agent, which is a trivial bot tell.
	cdpUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
)

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// cdpMsg is one frame off the DevTools websocket: either a command result (ID
// set) or an event (Method set). SessionID routes it to a flat session.
type cdpMsg struct {
	ID        *json.Number    `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

type chromiumRT struct {
	resolver func() string
	insecure bool
	fallback http.RoundTripper // uTLS Go transport, used when Chromium can't launch

	mu    sync.Mutex // serializes the synchronous part of a RoundTrip + Chromium lifecycle
	cmd   *exec.Cmd
	ws    *websocket.Conn
	proxy string // proxy the running Chromium was launched with

	writeMu sync.Mutex
	nextID  int

	sessMu    sync.Mutex
	sessions  map[string]chan cdpMsg
	browserCh chan cdpMsg
}

func newChromiumRT(resolver func() string, insecure bool, fallback http.RoundTripper) *chromiumRT {
	return &chromiumRT{
		resolver:  resolver,
		insecure:  insecure,
		fallback:  fallback,
		sessions:  map[string]chan cdpMsg{},
		browserCh: make(chan cdpMsg, 512),
	}
}

// normalizeProxy adds a scheme to a bare host:port proxy so Chromium's
// --proxy-server parses it. Tor egress is SOCKS5; an explicit scheme (http://,
// socks5://, socks4://) is passed through untouched.
func normalizeProxy(p string) string {
	if p == "" || strings.Contains(p, "://") {
		return p
	}
	return "socks5://" + p
}

// findChrome locates the Playwright-baked Chromium binary. ARTEX_CDP_CHROME
// overrides; otherwise the newest chromium-*/chrome-linux64/chrome under any
// Playwright cache (this user's $HOME, /root, or any /home user) is used. The
// container runs the server as a non-root UID while the binary lives under
// /root/.cache (traversable), and a dev host keeps it under $HOME.
func findChrome() (string, error) {
	if p := os.Getenv(cdpChromeEnv); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	patterns := []string{
		"/root/.cache/ms-playwright/chromium-*/chrome-linux64/chrome",
		filepath.Join(os.Getenv("HOME"), ".cache/ms-playwright/chromium-*/chrome-linux64/chrome"),
		"/home/*/.cache/ms-playwright/chromium-*/chrome-linux64/chrome",
	}
	var matches []string
	seen := map[string]bool{}
	for _, pat := range patterns {
		got, _ := filepath.Glob(pat)
		for _, m := range got {
			if !seen[m] {
				seen[m] = true
				matches = append(matches, m)
			}
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no chromium binary found under any ms-playwright cache")
	}
	sort.Strings(matches)
	return matches[len(matches)-1], nil
}

// ensureChromium (re)launches the shared headless Chromium for the given proxy
// and connects the DevTools websocket. Caller holds no lock; this takes c.mu.
func (c *chromiumRT) ensureChromium(proxy string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd != nil && c.cmd.Process != nil && c.ws != nil && c.proxy == proxy {
		return nil // reuse
	}
	c.shutdownLocked()

	bin, err := findChrome()
	if err != nil {
		return err
	}
	// Kill orphans from a prior crash so the fixed debug port is free.
	if out, err := exec.Command("pkill", "-f", cdpUserDir).CombinedOutput(); err != nil && out != nil {
		_ = out // pkill returns nonzero when nothing matched; harmless
	}
	args := []string{
		"--headless=new",
		fmt.Sprintf("--remote-debugging-port=%d", cdpPort),
		"--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + cdpUserDir,
		"--no-sandbox",
		// Let the about:blank tab fetch any origin without CORS, so jsFetch needs
		// no origin navigation (which would add a GET / and a /favicon.ico to every
		// request the MCP server sees).
		"--disable-web-security",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--user-agent=" + cdpUA,
		"--disable-features=TranslateUI,MediaRouter",
		"about:blank",
	}
	if proxy != "" {
		args = append(args, "--proxy-server="+normalizeProxy(proxy))
		args = append(args, "--proxy-bypass-list=<-loopback>")
	}
	if c.insecure {
		args = append(args, "--ignore-certificate-errors")
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cdp chromium start: %w", err)
	}
	c.cmd = cmd
	c.proxy = proxy

	wsURL, err := c.waitForDevTools()
	if err != nil {
		c.shutdownLocked()
		return err
	}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		c.shutdownLocked()
		return fmt.Errorf("cdp ws dial: %w", err)
	}
	c.ws = conn
	go c.readLoop(conn)
	return nil
}

func (c *chromiumRT) waitForDevTools() (string, error) {
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", cdpPort))
		if err == nil {
			var v struct {
				WebSocketDebuggerUrl string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&v)
			resp.Body.Close()
			if v.WebSocketDebuggerUrl != "" {
				return v.WebSocketDebuggerUrl, nil
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return "", fmt.Errorf("chromium devtools endpoint not ready on :%d", cdpPort)
}

// shutdownLocked stops the Chromium process + websocket. Caller holds c.mu.
func (c *chromiumRT) shutdownLocked() {
	if c.ws != nil {
		_ = c.ws.Close()
		c.ws = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
	}
	c.cmd = nil
	c.proxy = ""
}

// readLoop pumps DevTools frames off the websocket, routing each to its flat
// session channel or the browser-level channel.
func (c *chromiumRT) readLoop(conn *websocket.Conn) {
	defer conn.Close()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			cdpDbg("readLoop EXITING: %v", err)
			return
		}
		var m cdpMsg
		if err := json.Unmarshal(data, &m); err != nil {
			continue
		}
		if m.SessionID != "" {
			c.sessMu.Lock()
			ch := c.sessions[m.SessionID]
			c.sessMu.Unlock()
			cdpDbg("readLoop msg sessionID=%s method=%s id=%v registered=%v", m.SessionID, m.Method, m.ID, ch != nil)
			if ch != nil {
				select {
				case ch <- m:
				default: // session backed up; drop rather than block the reader
				}
			}
		} else {
			select {
			case c.browserCh <- m:
			default:
			}
		}
	}
}

// send writes a CDP command and waits for its result off ch, forwarding any
// interleaved events to onEvent (may be nil). Used for the setup calls where no
// request-paused events are expected yet.
func (c *chromiumRT) send(ch chan cdpMsg, method string, params map[string]any, sid string) (json.RawMessage, error) {
	c.writeMu.Lock()
	c.nextID++
	id := c.nextID
	c.writeMu.Unlock()

	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if sid != "" {
		msg["sessionId"] = sid
	}
	data, _ := json.Marshal(msg)
	c.writeMu.Lock()
	err := c.ws.WriteMessage(websocket.TextMessage, data)
	c.writeMu.Unlock()
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(30 * time.Second)
	idStr := fmt.Sprintf("%d", id)
	for {
		select {
		case m := <-ch:
			if m.ID != nil && m.ID.String() == idStr {
				if m.Error != nil {
					return nil, fmt.Errorf("cdp %s: %d %s", method, m.Error.Code, m.Error.Message)
				}
				return m.Result, nil
			}
			// an event arrived while waiting; ignore (setup phase)
		case <-time.After(time.Until(deadline)):
			return nil, fmt.Errorf("cdp %s timed out", method)
		}
	}
}

func (c *chromiumRT) callBrowser(method string, params map[string]any) (json.RawMessage, error) {
	return c.send(c.browserCh, method, params, "")
}

func strField(raw json.RawMessage, key string) (string, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	s, _ := m[key].(string)
	return s, nil
}

// cdpDoc is the captured main-frame response.
type cdpDoc struct {
	requestID string
	status    int
	header    http.Header
	mimeType  string
}

// writeCmd sends a CDP command (fire-and-forget id allocation + ws write) and
// returns the id so the caller can correlate the result off the session channel.
func (c *chromiumRT) writeCmd(method string, params map[string]any, sid string) int {
	c.writeMu.Lock()
	c.nextID++
	id := c.nextID
	c.writeMu.Unlock()
	msg := map[string]any{"id": id, "method": method, "params": params}
	if sid != "" {
		msg["sessionId"] = sid
	}
	data, _ := json.Marshal(msg)
	c.writeMu.Lock()
	werr := c.ws.WriteMessage(websocket.TextMessage, data)
	c.writeMu.Unlock()
	cdpDbg("writeCmd %s id=%d werr=%v", method, id, werr)
	return id
}

// cdpDbg is temporary SSE-path debug logging (stderr), gated by ARTEX_CDP_DEBUG.
func cdpDbg(format string, args ...any) {
	if os.Getenv("ARTEX_CDP_DEBUG") == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "CDPDBG "+format+"\n", args...)
}

func dumpDbg(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func truncDbg(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// cdpID returns the integer CDP message id, or false for events (no id).
func cdpID(m cdpMsg) (int64, bool) {
	if m.ID == nil {
		return 0, false
	}
	v, err := m.ID.Int64()
	if err != nil {
		return 0, false
	}
	return v, true
}

// RoundTrip drives one HTTP request through the shared Chromium over CDP. The
// navigation is intercepted by the Fetch domain and rewritten to the request's
// method/headers/body, so Chromium itself issues it (Chromium TLS + HTTP/2
// fingerprint) over the configured proxy. Buffered responses are read with
// Network.getResponseBody; text/event-stream responses are piped live from
// Network.dataReceived chunks by a detached goroutine.
func (c *chromiumRT) RoundTrip(req *http.Request) (*http.Response, error) {
	proxy := ""
	if c.resolver != nil {
		proxy = c.resolver()
	}
	cdpDbg("RoundTrip start %s %s proxy=%q", req.Method, req.URL.Redacted(), proxy)
	if err := c.ensureChromium(proxy); err != nil {
		if c.fallback != nil {
			return c.fallback.RoundTrip(req)
		}
		return nil, err
	}
	cdpDbg("RoundTrip chromium ready ws=%v", c.ws != nil)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ws == nil {
		return nil, fmt.Errorf("cdp: websocket not connected")
	}
	cdpDbg("RoundTrip acquired mu")

	var bodyBytes []byte
	if req.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}

	trRaw, err := c.callBrowser("Target.createTarget", map[string]any{"url": "about:blank"})
	cdpDbg("createTarget err=%v raw=%s", err, truncDbg(dumpDbg(trRaw), 120))
	if err != nil {
		return nil, err
	}
	targetID, _ := strField(trRaw, "targetId")
	if targetID == "" {
		return nil, fmt.Errorf("cdp createTarget: empty targetId")
	}
	atRaw, err := c.callBrowser("Target.attachToTarget", map[string]any{"targetId": targetID, "flatten": true})
	cdpDbg("attachToTarget err=%v raw=%s", err, truncDbg(dumpDbg(atRaw), 120))
	if err != nil {
		c.callBrowser("Target.closeTarget", map[string]any{"targetId": targetID})
		return nil, err
	}
	sessionID, _ := strField(atRaw, "sessionId")
	if sessionID == "" {
		c.callBrowser("Target.closeTarget", map[string]any{"targetId": targetID})
		return nil, fmt.Errorf("cdp attachToTarget: empty sessionId")
	}
	cdpDbg("sessionID=%s targetID=%s", sessionID, targetID)

	ch := make(chan cdpMsg, 512)
	c.sessMu.Lock()
	c.sessions[sessionID] = ch
	c.sessMu.Unlock()
	cleanup := func() {
		c.sessMu.Lock()
		delete(c.sessions, sessionID)
		c.sessMu.Unlock()
		_, _ = c.callBrowser("Target.closeTarget", map[string]any{"targetId": targetID})
	}

	// Build extra headers from the request (for Authorization etc.) so we can
	// intercept only at the Response stage — Request-stage interception makes
	// Chromium buffer the response, breaking SSE streaming.
	extraHeaders := map[string]any{}
	for k, v := range req.Header {
		if len(v) > 0 {
			extraHeaders[k] = v[0]
		}
	}

	// Unified path: navigate the tab to the target origin (a same-origin context so
	// fetch is not preflighted), then run fetch() in-page. SSE responses stream
	// chunk-by-chunk via console.log; everything else returns the full response.
	// There is exactly one connection to the endpoint per call — the old path
	// navigated the tab to the URL itself AND re-fetched it in JS, opening two
	// /sse connections whose handlers raced on the server's shared message channel.
	return c.jsFetch(ch, sessionID, req, bodyBytes, extraHeaders, cleanup)
}

// jsFetch issues the request as an in-page JS fetch from the blank about:blank
// tab. Chromium runs with --disable-web-security, so a cross-origin fetch needs no
// CORS and no origin navigation — the tab stays on about:blank and the MCP server
// sees only the one real request (no extra GET / and no /favicon.ico per call).
// Page.navigate can't carry a POST body reliably, and navigating to the URL itself
// plus a JS re-fetch opened two connections to SSE endpoints, so the fetch is done
// entirely in-page and branched on content type: text/event-stream streams
// chunk-by-chunk through console.log, anything else returns the whole response.
func (c *chromiumRT) jsFetch(ch chan cdpMsg, sessionID string, req *http.Request, bodyBytes []byte, extraHeaders map[string]any, cleanup func()) (*http.Response, error) {
	if _, err := c.send(ch, "Runtime.enable", nil, sessionID); err != nil {
		cleanup()
		return nil, err
	}

	urlJSON, _ := json.Marshal(req.URL.String())
	methodJSON, _ := json.Marshal(req.Method)
	bodyJSON, _ := json.Marshal(string(bodyBytes))
	headersJSON, _ := json.Marshal(extraHeaders)
	js := fmt.Sprintf(`
(async () => {
  try {
    const resp = await fetch(%s, {method: %s, headers: %s, body: %s || undefined});
    const ct = (resp.headers.get('content-type') || '');
    if (ct.indexOf('text/event-stream') !== -1) {
      console.log('SSE_MODE');
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let n = 0;
      while (true) {
        const r = await reader.read();
        if (r.done) { console.log('SSE_DONE'); break; }
        console.log('SSE_CHUNK:' + n + ':' + btoa(decoder.decode(r.value, {stream: true})));
        n++;
        if (n > 100000) { console.log('SSE_DONE'); break; }
      }
    } else {
      const text = await resp.text();
      const headers = {};
      resp.headers.forEach((v, k) => { headers[k] = v; });
      console.log('JSON_RESULT:' + btoa(unescape(encodeURIComponent(JSON.stringify({status: resp.status, headers: headers, body: text})))));
    }
  } catch (e) {
    console.log('FETCH_ERROR:' + e.message);
  }
})()
`, urlJSON, methodJSON, headersJSON, bodyJSON)

	// Fire the JS without awaiting: SSE streams for a long time, and the result
	// arrives as console.log markers consumed below.
	c.writeCmd("Runtime.evaluate", map[string]any{"expression": js, "awaitPromise": false}, sessionID)

	// Wait for the first marker to decide SSE vs. a complete response.
	pr, pw := io.Pipe()
	marker := ""
	markerDeadline := time.Now().Add(30 * time.Second)
forMarker:
	for {
		select {
		case mm := <-ch:
			val := cdpConsoleValue(mm)
			if strings.HasPrefix(val, "SSE_MODE") || strings.HasPrefix(val, "JSON_RESULT:") || strings.HasPrefix(val, "FETCH_ERROR:") {
				marker = val
				break forMarker
			}
		case <-req.Context().Done():
			cleanup()
			return nil, req.Context().Err()
		case <-time.After(time.Until(markerDeadline)):
			cleanup()
			return nil, fmt.Errorf("cdp js fetch: no response marker for %s", req.URL.Redacted())
		}
	}

	if strings.HasPrefix(marker, "JSON_RESULT:") {
		cleanup()
		decoded, derr := base64.StdEncoding.DecodeString(strings.TrimPrefix(marker, "JSON_RESULT:"))
		if derr != nil {
			return nil, fmt.Errorf("cdp js fetch decode: %w", derr)
		}
		var out struct {
			Status  int               `json:"status"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		}
		if uerr := json.Unmarshal(decoded, &out); uerr != nil {
			return nil, fmt.Errorf("cdp js fetch result parse: %w", uerr)
		}
		doc := &cdpDoc{status: out.Status, header: http.Header{}}
		for k, v := range out.Headers {
			doc.header.Set(k, v)
		}
		return buildResponse(req, doc, []byte(out.Body)), nil
	}
	if strings.HasPrefix(marker, "FETCH_ERROR:") {
		cleanup()
		return nil, fmt.Errorf("cdp js fetch: %s", strings.TrimPrefix(marker, "FETCH_ERROR:"))
	}

	// SSE_MODE: return a pipe-backed streaming response and pump chunks in the
	// background until the stream ends.
	doc := &cdpDoc{status: 200, header: http.Header{}}
	doc.header.Set("Content-Type", "text/event-stream")
	resp := buildResponse(req, doc, nil)
	// Wrap the pipe reader so that when the caller closes the response body
	// (Client.Close), pumpSSEChunks tears down the Chromium-side fetch right away
	// instead of idling until the 120s timeout — otherwise the origin's SSE
	// connection stays open and httptest.Server.Close blocks on it.
	done := make(chan struct{})
	resp.Body = &closeNotifyReader{Reader: pr, onClose: func() { close(done) }}
	resp.ContentLength = -1
	resp.Close = true
	go c.pumpSSEChunks(ch, sessionID, pw, done, req.Context(), cleanup)
	return resp, nil
}

// closeNotifyReader closes a channel when the response body is closed, so the
// background SSE pump can stop promptly.
type closeNotifyReader struct {
	io.Reader
	onClose func()
	once    sync.Once
}

func (r *closeNotifyReader) Close() error {
	r.once.Do(r.onClose)
	if c, ok := r.Reader.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// pumpSSEChunks forwards SSE_CHUNK console.log markers to pw until SSE_DONE.
func (c *chromiumRT) pumpSSEChunks(ch chan cdpMsg, sessionID string, pw *io.PipeWriter, done chan struct{}, ctx context.Context, cleanup func()) {
	defer func() {
		_ = pw.Close()
		cleanup()
	}()
	idle := time.NewTicker(120 * time.Second)
	defer idle.Stop()
	for {
		select {
		case <-done:
			cdpDbg("pumpSSEChunks: response body closed by client")
			return
		case <-ctx.Done():
			cdpDbg("pumpSSEChunks: request context done")
			return
		case <-idle.C:
			cdpDbg("pumpSSEChunks idle timeout")
			return
		case mm := <-ch:
			val := cdpConsoleValue(mm)
			switch {
			case strings.HasPrefix(val, "SSE_CHUNK:"):
				parts := strings.SplitN(val, ":", 3)
				if len(parts) == 3 {
					if chunk, err := base64.StdEncoding.DecodeString(parts[2]); err == nil {
						if _, werr := pw.Write(chunk); werr != nil {
							return
						}
					}
				}
			case strings.HasPrefix(val, "SSE_DONE"), strings.HasPrefix(val, "FETCH_ERROR:"):
				return
			}
		}
	}
}

// cdpConsoleValue extracts the first string argument of a console.log event.
func cdpConsoleValue(m cdpMsg) string {
	if m.Method != "Runtime.consoleAPICalled" {
		return ""
	}
	var p struct {
		Args []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"args"`
	}
	_ = json.Unmarshal(m.Params, &p)
	if len(p.Args) > 0 && p.Args[0].Type == "string" {
		return p.Args[0].Value
	}
	return ""
}

func (c *chromiumRT) sessionChan(sid string) chan cdpMsg {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	if ch, ok := c.sessions[sid]; ok {
		return ch
	}
	return make(chan cdpMsg, 1)
}

// sessionRegistered reports whether sid still has a live session channel.
func (c *chromiumRT) sessionRegistered(sid string) bool {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	_, ok := c.sessions[sid]
	return ok
}

// browserChan returns the browser-level channel (where flat, sessionId-less
// responses like Stream.read land).
func (c *chromiumRT) browserChan() chan cdpMsg {
	return c.browserCh
}

func buildResponse(req *http.Request, doc *cdpDoc, body []byte) *http.Response {
	resp := &http.Response{
		Status:     fmt.Sprintf("%d %s", doc.status, http.StatusText(doc.status)),
		StatusCode: doc.status,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     doc.header,
		Request:    req,
	}
	if body != nil {
		resp.Body = io.NopCloser(strings.NewReader(string(body)))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	}
	return resp
}

// Debug helper to log all messages in pumpSSEBody
