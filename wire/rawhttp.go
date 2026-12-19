// Package wire sends and receives raw HTTP/1.1 and HTTP/2 traffic without
// net/http request normalization. It preserves header order, casing and
// duplicates, and gives callers explicit control over connection timing.
package wire

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxRawHeadBytes = 64 << 10
	maxRawBodyBytes = 16 << 20
	maxRawBuffered  = maxRawHeadBytes + maxRawBodyBytes
)

// Header is one raw header line. Order, casing and duplicates are kept.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RawHTTPRequest is one raw HTTP request. Body is sent byte for byte after
// the assembled head; no Content-Length or Transfer-Encoding header is added
// or rewritten unless the caller supplied one.
type RawHTTPRequest struct {
	Method          string            `json:"method,omitempty"`
	URL             string            `json:"url"`
	Headers         []Header          `json:"headers,omitempty"`
	Body            []byte            `json:"body,omitempty"`
	TLSServerName   string            `json:"tls_server_name,omitempty"`
	TimeoutMS       int               `json:"timeout_ms,omitempty"`
	TLSRootCAs      *x509.CertPool    `json:"-"`
	TLSCertificates []tls.Certificate `json:"-"`
	TLSInsecure     bool              `json:"-"` // tests only; the tool never sets it
	// SendCheck, when set, revalidates authorization immediately before the
	// request bytes cross the network (stateful lease ownership, etc.).
	SendCheck func() error `json:"-"`
}

// DialContext opens a TCP connection to addr. The agent tool supplies a
// callback that validates and pins the destination through the task egress
// policy; tests can supply net.Dialer.DialContext.
type DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

// RawHTTPResult is the raw response and request bytes of one exchange.
type RawHTTPResult struct {
	StatusLine       string   `json:"status_line,omitempty"`
	StatusCode       int      `json:"status,omitempty"`
	Headers          []Header `json:"headers,omitempty"`
	Body             []byte   `json:"body,omitempty"`
	RequestHead      []byte   `json:"-"`
	RequestBody      []byte   `json:"-"`
	ResponseHead     []byte   `json:"-"`
	ResponseBody     []byte   `json:"-"`
	DurationMS       int64    `json:"duration_ms"`
	Truncated        bool     `json:"truncated,omitempty"`
	Error            string   `json:"error,omitempty"`
	ExchangeID       string   `json:"exchange_id,omitempty"`
	RequestBytesSent int      `json:"request_bytes_sent,omitempty"`
	MaybeSent        bool     `json:"maybe_sent,omitempty"`
}

type targetInfo struct {
	scheme string
	host   string
	port   int
	addr   string
	path   string
}

func parseRequestURL(rawURL string) (targetInfo, *url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return targetInfo{}, nil, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return targetInfo{}, nil, fmt.Errorf("URL scheme must be http or https")
	}
	if u.User != nil {
		return targetInfo{}, nil, errors.New("URL must not carry user info")
	}
	host := u.Hostname()
	if host == "" {
		return targetInfo{}, nil, errors.New("URL has no host")
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return targetInfo{}, nil, fmt.Errorf("invalid port %q", p)
		}
		port = n
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	return targetInfo{
		scheme: scheme,
		host:   host,
		port:   port,
		addr:   net.JoinHostPort(host, strconv.Itoa(port)),
		path:   path,
	}, u, nil
}

func requestMethod(method string) string {
	m := strings.TrimSpace(method)
	if m == "" {
		return "GET"
	}
	return m
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return false
		}
	}
	return true
}

func validHeaderText(s string) bool {
	return !strings.ContainsAny(s, "\r\n\x00")
}

// BuildRequest returns the exact head (through the blank line) and body of a
// raw HTTP/1.1 request. Provided headers keep their order, names, values and
// duplicates. If no Host header is provided, one is appended so the request is
// usable by a normal HTTP/1.1 server; no other header is changed or added.
func (r RawHTTPRequest) BuildRequest() (head, body []byte, ti targetInfo, err error) {
	ti, _, err = parseRequestURL(r.URL)
	if err != nil {
		return nil, nil, targetInfo{}, err
	}
	method := requestMethod(r.Method)
	if !validToken(method) {
		return nil, nil, targetInfo{}, fmt.Errorf("invalid method %q", r.Method)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, ti.path)
	hasHost := false
	for _, h := range r.Headers {
		name := strings.TrimSpace(h.Name)
		if !validToken(name) {
			return nil, nil, targetInfo{}, fmt.Errorf("invalid header name %q", h.Name)
		}
		if !validHeaderText(h.Value) {
			return nil, nil, targetInfo{}, fmt.Errorf("header %s contains a line break", name)
		}
		if strings.EqualFold(name, "host") {
			if err := validateHostHeaderValue(h.Value, ti); err != nil {
				return nil, nil, targetInfo{}, err
			}
			hasHost = true
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	if !hasHost {
		host := ti.host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if (ti.scheme == "http" && ti.port != 80) || (ti.scheme == "https" && ti.port != 443) {
			host = net.JoinHostPort(ti.host, strconv.Itoa(ti.port))
		}
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteString("\r\n")
	}
	if err := validateTLSServerName(r.TLSServerName, ti); err != nil {
		return nil, nil, targetInfo{}, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), append([]byte(nil), r.Body...), ti, nil
}

func defaultTargetPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// validateHostHeaderValue keeps the Host authority the application receives
// within the URL target that was approved: mismatch would let a shared ingress
// route the request to a different virtual service.
func validateHostHeaderValue(value string, ti targetInfo) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return errors.New("empty Host header")
	}
	host, port := v, ""
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return fmt.Errorf("invalid Host header %q", value)
		}
		host = v[1:end]
		rest := v[end+1:]
		if rest != "" {
			if rest[0] != ':' {
				return fmt.Errorf("invalid Host header %q", value)
			}
			port = rest[1:]
		}
	} else if strings.Count(v, ":") == 1 {
		host, port, _ = strings.Cut(v, ":")
	} else if strings.Contains(v, ":") {
		return fmt.Errorf("invalid Host header %q", value)
	}
	if host == "" {
		return fmt.Errorf("invalid Host header %q", value)
	}
	if !strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(ti.host, ".")) {
		return fmt.Errorf("Host header %q does not match URL host %q", value, ti.host)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || n != ti.port {
			return fmt.Errorf("Host header %q does not match URL port %d", value, ti.port)
		}
	} else if ti.port != defaultTargetPort(ti.scheme) {
		return fmt.Errorf("Host header %q omits the non-default URL port %d", value, ti.port)
	}
	return nil
}

func validateTLSServerName(serverName string, ti targetInfo) error {
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return nil
	}
	if !strings.EqualFold(strings.TrimSuffix(serverName, "."), strings.TrimSuffix(ti.host, ".")) {
		return fmt.Errorf("tls_server_name %q does not match URL host %q", serverName, ti.host)
	}
	return nil
}

func runSendCheck(check func() error) error {
	if check == nil {
		return nil
	}
	return check()
}

func timeoutDuration(req RawHTTPRequest) time.Duration {
	if req.TimeoutMS <= 0 {
		return 5 * time.Second
	}
	return time.Duration(req.TimeoutMS) * time.Millisecond
}

func requestDeadline(ctx context.Context, req RawHTTPRequest, start time.Time) time.Time {
	deadline := start.Add(timeoutDuration(req))
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return deadline
}

func dialRaw(ctx context.Context, req RawHTTPRequest, ti targetInfo, dial DialContext, alpn ...string) (net.Conn, error) {
	return dialRawWithDeadline(ctx, req, ti, dial, requestDeadline(ctx, req, time.Now()), alpn...)
}

func dialRawWithDeadline(ctx context.Context, req RawHTTPRequest, ti targetInfo, dial DialContext, deadline time.Time, alpn ...string) (net.Conn, error) {
	if dial == nil {
		return nil, errors.New("wire: no dialer configured")
	}
	opCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	conn, err := dial(opCtx, "tcp", ti.addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if ti.scheme != "https" {
		return conn, nil
	}
	cfg := &tls.Config{
		ServerName:         ti.host,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            req.TLSRootCAs,
		Certificates:       req.TLSCertificates,
		InsecureSkipVerify: req.TLSInsecure, //nolint:gosec // tests only; tool never sets it
	}
	if req.TLSServerName != "" {
		cfg.ServerName = req.TLSServerName
	}
	if len(alpn) > 0 {
		cfg.NextProtos = append([]string(nil), alpn...)
	} else {
		cfg.NextProtos = []string{"http/1.1"}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(opCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return tc, nil
}

// interruptConnOnCancel aborts the connection if ctx is canceled while the
// operation is active. Closing the underlying transport (rather than only
// moving the deadline) cannot be undone by a later SetDeadline/SetReadDeadline.
// The returned stop function detaches the hook.
func interruptConnOnCancel(ctx context.Context, conn net.Conn) func() {
	if ctx == nil || ctx.Done() == nil {
		return func() {}
	}
	stop := context.AfterFunc(ctx, func() {
		abortConn(conn)
	})
	return func() { stop() }
}

func abortConn(conn net.Conn) {
	if tc, ok := conn.(*tls.Conn); ok {
		_ = tc.NetConn().Close()
		return
	}
	_ = conn.Close()
}

// DoRawHTTP sends one raw HTTP/1.1 request over a connection opened with dial
// and returns the raw response bytes with status and headers parsed without
// normalizing them.
func DoRawHTTP(ctx context.Context, req RawHTTPRequest, dial DialContext) (RawHTTPResult, error) {
	head, body, ti, err := req.BuildRequest()
	if err != nil {
		return RawHTTPResult{}, err
	}
	start := time.Now()
	deadline := requestDeadline(ctx, req, start)
	conn, err := dialRaw(ctx, req, ti, dial, "http/1.1")
	if err != nil {
		return RawHTTPResult{}, err
	}
	graceful := true
	stopCancel := interruptConnOnCancel(ctx, conn)
	defer func() {
		stopCancel()
		if graceful {
			_ = conn.Close()
		} else {
			abortConn(conn)
		}
	}()
	_ = conn.SetDeadline(deadline)
	if err := runSendCheck(req.SendCheck); err != nil {
		graceful = false
		return RawHTTPResult{}, err
	}
	full := make([]byte, 0, len(head)+len(body))
	full = append(full, head...)
	full = append(full, body...)
	written, werr := writeAllCount(conn, full)
	if werr != nil {
		graceful = false
		res := RawHTTPResult{
			RequestHead:      append([]byte(nil), head...),
			RequestBody:      append([]byte(nil), body...),
			RequestBytesSent: written,
			MaybeSent:        written > 0,
			DurationMS:       time.Since(start).Milliseconds(),
			Error:            fmt.Sprintf("write request after %d of %d bytes: %v", written, len(full), werr),
		}
		return res, werr
	}
	closeWrite(conn)
	res, err := readRawResponse(conn, requestMethod(req.Method))
	res.RequestHead = append([]byte(nil), head...)
	res.RequestBody = append([]byte(nil), body...)
	res.RequestBytesSent = written
	res.MaybeSent = written > 0
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil || res.Truncated {
		// A response read failure or partial capture must not leave graceful
		// TLS close_notify waiting on a dead/unfinished peer.
		graceful = false
	}
	return res, err
}

func writeAllCount(conn net.Conn, data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			written += n
			data = data[n:]
		}
		if err != nil {
			return written, err
		}
		if n <= 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func writeAll(conn net.Conn, data []byte) error {
	_, err := writeAllCount(conn, data)
	return err
}

func closeWrite(conn net.Conn) {
	if _, isTLS := conn.(*tls.Conn); isTLS {
		// A TLS close_notify is not an HTTP half-close; ordinary HTTPS
		// servers frame the response with Content-Length/chunked/Connection.
		return
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

type bodyFramingKind int

const (
	framingEOF bodyFramingKind = iota
	framingChunked
	framingLength
)

type responseFraming struct {
	kind   bodyFramingKind
	length int64
	err    error
}

func framingForResponse(method string, status int, headers []Header) responseFraming {
	if strings.EqualFold(method, "HEAD") || status == 204 || status == 304 || status == 101 || (status >= 100 && status < 200) {
		return responseFraming{kind: framingLength, length: 0}
	}
	var teTokens []string
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "transfer-encoding") {
			continue
		}
		for _, token := range strings.Split(h.Value, ",") {
			if v := strings.ToLower(strings.TrimSpace(token)); v != "" {
				teTokens = append(teTokens, v)
			}
		}
	}
	if len(teTokens) > 0 {
		if teTokens[len(teTokens)-1] == "chunked" {
			return responseFraming{kind: framingChunked}
		}
		return responseFraming{kind: framingEOF}
	}
	var lengths []int64
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "content-length") {
			continue
		}
		for _, part := range strings.Split(h.Value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				return responseFraming{err: fmt.Errorf("invalid Content-Length %q", h.Value)}
			}
			for i := 0; i < len(part); i++ {
				if part[i] < '0' || part[i] > '9' {
					return responseFraming{err: fmt.Errorf("invalid Content-Length %q", h.Value)}
				}
			}
			n, err := strconv.ParseInt(part, 10, 64)
			if err != nil {
				return responseFraming{err: fmt.Errorf("invalid Content-Length %q", h.Value)}
			}
			lengths = append(lengths, n)
		}
	}
	if len(lengths) > 0 {
		for _, n := range lengths[1:] {
			if n != lengths[0] {
				return responseFraming{err: errors.New("conflicting Content-Length headers")}
			}
		}
		return responseFraming{kind: framingLength, length: lengths[0]}
	}
	return responseFraming{kind: framingEOF}
}

func readRawResponse(conn net.Conn, method string) (RawHTTPResult, error) {
	var buf []byte
	tmp := make([]byte, 32*1024)
	var readErr error
	limitHit := false
	headEnd := 0 // absolute end of the final response head, including its delimiter
	chunkPos := 0
	var headers []Header
	status := 0
	for {
		if headEnd == 0 {
			if _, he, sep, _, hdrs, st, ok := findFinalResponseHead(buf); ok {
				end := he + sep
				if end > maxRawHeadBytes {
					return RawHTTPResult{}, fmt.Errorf("response head exceeds %d bytes", maxRawHeadBytes)
				}
				headEnd, headers, status = end, hdrs, st
			} else if len(buf) > maxRawHeadBytes {
				return RawHTTPResult{}, fmt.Errorf("response head exceeds %d bytes", maxRawHeadBytes)
			}
		}
		if headEnd > 0 {
			fr := framingForResponse(method, status, headers)
			if fr.err != nil {
				break
			}
			if fr.kind == framingChunked {
				complete, next := chunkedProgressAt(buf[headEnd:], chunkPos)
				chunkPos = next
				if complete {
					break
				}
			} else if responseBodyComplete(method, status, headers, buf[headEnd:]) {
				break
			}
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			if len(buf)+n > maxRawBuffered {
				allowed := maxRawBuffered - len(buf)
				if allowed > 0 {
					buf = append(buf, tmp[:allowed]...)
				}
				if headEnd == 0 {
					_, he, sep, _, _, _, ok := findFinalResponseHead(buf)
					if !ok || he+sep > maxRawHeadBytes {
						return RawHTTPResult{}, fmt.Errorf("response head exceeds %d bytes", maxRawHeadBytes)
					}
				}
				limitHit = true
				break
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			readErr = err
			break
		}
	}
	if headEnd == 0 {
		if _, he, sep, _, _, _, ok := findFinalResponseHead(buf); ok {
			if he+sep > maxRawHeadBytes {
				return RawHTTPResult{}, fmt.Errorf("response head exceeds %d bytes", maxRawHeadBytes)
			}
		} else if len(buf) > maxRawHeadBytes {
			return RawHTTPResult{}, fmt.Errorf("response head exceeds %d bytes", maxRawHeadBytes)
		}
	}
	res, err := parseRawResponse(buf, method)
	if err != nil {
		if len(res.ResponseHead) > 0 {
			if limitHit {
				res.Truncated = true
			}
			return res, err
		}
		return RawHTTPResult{}, readErrOr(err, readErr)
	}
	if limitHit {
		res.Truncated = true
	}
	if readErr != nil && !isEOF(readErr) && !isTimeout(readErr) {
		res.Truncated = true
		return res, readErr
	}
	if readErr != nil && isTimeout(readErr) {
		res.Truncated = true
		if len(res.ResponseHead) == 0 {
			return RawHTTPResult{}, readErr
		}
		return res, nil
	}
	return res, nil
}

func readErrOr(parseErr, readErr error) error {
	if readErr != nil {
		return readErr
	}
	return parseErr
}

func isEOF(err error) bool { return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func findHeadEnd(buf []byte) (index, sepLen int) {
	if crlf := bytes.Index(buf, []byte("\r\n\r\n")); crlf >= 0 {
		if lf := bytes.Index(buf[:crlf], []byte("\n\n")); lf >= 0 {
			return lf, 2
		}
		return crlf, 4
	}
	if lf := bytes.Index(buf, []byte("\n\n")); lf >= 0 {
		return lf, 2
	}
	return -1, 0
}

// findFinalResponseHead skips interim 1xx heads (except 101 Switching
// Protocols) and returns the final response head and absolute offsets.
func findFinalResponseHead(buf []byte) (offset, headEnd, sepLen int, first string, headers []Header, status int, ok bool) {
	off := 0
	for off < len(buf) {
		he, sep := findHeadEnd(buf[off:])
		if he < 0 {
			return 0, 0, 0, "", nil, 0, false
		}
		line, hdrs := parseHead(buf[off : off+he])
		st := rawStatusFromLine(line)
		if st >= 100 && st < 200 && st != 101 {
			off += he + sep
			continue
		}
		return off, off + he, sep, line, hdrs, st, true
	}
	return 0, 0, 0, "", nil, 0, false
}

func parseHead(head []byte) (string, []Header) {
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", nil
	}
	var out []Header
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		out = append(out, Header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
	}
	return lines[0], out
}

func rawStatusFromLine(line string) int {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
		return 0
	}
	n, _ := strconv.Atoi(fields[1])
	return n
}

func responseBodyComplete(method string, status int, headers []Header, body []byte) bool {
	fr := framingForResponse(method, status, headers)
	if fr.err != nil {
		return false
	}
	switch fr.kind {
	case framingChunked:
		return chunkedComplete(body)
	case framingLength:
		return int64(len(body)) >= fr.length
	default:
		return false
	}
}

func chunkedComplete(body []byte) bool {
	complete, _ := chunkedProgressAt(body, 0)
	return complete
}

// chunkedProgressAt resumes chunk parsing at start (the beginning of the first
// not-yet-confirmed chunk) and returns the next resume offset, so repeated
// reads do not reparse every completed chunk from the beginning.
func chunkedProgressAt(body []byte, start int) (complete bool, next int) {
	if start < 0 {
		start = 0
	}
	i := start
	for {
		chunkStart := i
		if i > len(body) {
			return false, len(body)
		}
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			return false, chunkStart
		}
		lineBytes := body[i : i+nl]
		i += nl + 1
		if len(lineBytes) > 0 && lineBytes[len(lineBytes)-1] == '\r' {
			lineBytes = lineBytes[:len(lineBytes)-1]
		}
		size, err := parseChunkSize(string(lineBytes))
		if err != nil || size < 0 {
			return false, chunkStart
		}
		if size == 0 {
			if bytes.HasPrefix(body[i:], []byte("\r\n")) || bytes.HasPrefix(body[i:], []byte("\n")) {
				return true, i
			}
			if _, sep := findHeadEnd(body[i:]); sep > 0 {
				return true, i
			}
			// Keep chunkStart so the next read re-enters at "0\r\n" instead of
			// landing inside an incomplete trailer header line.
			return false, chunkStart
		}
		if size > int64(len(body)-i) {
			return false, chunkStart
		}
		i += int(size)
		if bytes.HasPrefix(body[i:], []byte("\r\n")) {
			i += 2
		} else if bytes.HasPrefix(body[i:], []byte("\n")) {
			i++
		} else {
			return false, chunkStart
		}
	}
}

func parseChunkSize(line string) (int64, error) {
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return 0, errors.New("empty chunk size")
	}
	n, err := strconv.ParseUint(line, 16, 63)
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

// parseRawResponse parses one raw HTTP/1.x response from buf without
// normalizing header lines. The body is the exact bytes after the final head.
func parseRawResponse(buf []byte, method string) (RawHTTPResult, error) {
	offset, headEnd, sepLen, first, headers, status, ok := findFinalResponseHead(buf)
	if !ok {
		return RawHTTPResult{}, errors.New("incomplete HTTP response head")
	}
	fields := strings.Fields(first)
	if len(fields) < 2 || !strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
		return RawHTTPResult{}, fmt.Errorf("malformed HTTP status line")
	}
	parsedStatus, err := strconv.Atoi(fields[1])
	if err != nil {
		return RawHTTPResult{}, fmt.Errorf("malformed HTTP status code")
	}
	status = parsedStatus
	rawHead := append([]byte(nil), buf[offset:headEnd+sepLen]...)
	body := append([]byte(nil), buf[headEnd+sepLen:]...)
	noBody := strings.EqualFold(method, "HEAD") || status == 204 || status == 304 || status == 101 || (status >= 100 && status < 200)
	if noBody {
		body = nil
	}
	res := RawHTTPResult{
		StatusLine:   first,
		StatusCode:   status,
		Headers:      headers,
		Body:         body,
		ResponseHead: rawHead,
		ResponseBody: body,
	}
	if noBody {
		return res, nil
	}
	fr := framingForResponse(method, status, headers)
	if fr.err != nil {
		return res, fr.err
	}
	switch fr.kind {
	case framingChunked:
		if !chunkedComplete(res.Body) {
			res.Truncated = true
		}
	case framingLength:
		if int64(len(res.Body)) < fr.length {
			res.Truncated = true
		}
	}
	return res, nil
}
