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
}

// DialContext opens a TCP connection to addr. The agent tool supplies a
// callback that validates and pins the destination through the task egress
// policy; tests can supply net.Dialer.DialContext.
type DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

// RawHTTPResult is the raw response and request bytes of one exchange.
type RawHTTPResult struct {
	StatusLine   string   `json:"status_line,omitempty"`
	StatusCode   int      `json:"status,omitempty"`
	Headers      []Header `json:"headers,omitempty"`
	Body         []byte   `json:"body,omitempty"`
	RequestHead  []byte   `json:"-"`
	RequestBody  []byte   `json:"-"`
	ResponseHead []byte   `json:"-"`
	ResponseBody []byte   `json:"-"`
	DurationMS   int64    `json:"duration_ms"`
	Truncated    bool     `json:"truncated,omitempty"`
	Error        string   `json:"error,omitempty"`
	ExchangeID   string   `json:"exchange_id,omitempty"`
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
			hasHost = true
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	if !hasHost {
		host := ti.host
		if (ti.scheme == "http" && ti.port != 80) || (ti.scheme == "https" && ti.port != 443) {
			host = net.JoinHostPort(ti.host, strconv.Itoa(ti.port))
		}
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes(), append([]byte(nil), r.Body...), ti, nil
}

func timeoutDuration(req RawHTTPRequest) time.Duration {
	if req.TimeoutMS <= 0 {
		return 5 * time.Second
	}
	return time.Duration(req.TimeoutMS) * time.Millisecond
}

func dialRaw(ctx context.Context, req RawHTTPRequest, ti targetInfo, dial DialContext, alpn ...string) (net.Conn, error) {
	if dial == nil {
		return nil, errors.New("wire: no dialer configured")
	}
	conn, err := dial(ctx, "tcp", ti.addr)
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
	hctx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, timeoutDuration(req))
		defer cancel()
	}
	if err := tc.HandshakeContext(hctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return tc, nil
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
	conn, err := dialRaw(ctx, req, ti, dial, "http/1.1")
	if err != nil {
		return RawHTTPResult{}, err
	}
	defer conn.Close()
	timeout := timeoutDuration(req)
	deadline := start.Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	full := make([]byte, 0, len(head)+len(body))
	full = append(full, head...)
	full = append(full, body...)
	if err := writeAll(conn, full); err != nil {
		return RawHTTPResult{}, fmt.Errorf("write request: %w", err)
	}
	closeWrite(conn)
	res, err := readRawResponse(conn, requestMethod(req.Method))
	res.RequestHead = append([]byte(nil), head...)
	res.RequestBody = append([]byte(nil), body...)
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		return res, err
	}
	return res, nil
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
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

// readRawResponse reads until the response is complete or the deadline passes.
// It preserves the response head bytes and raw body bytes; no header is
// rewritten.
func readRawResponse(conn net.Conn, method string) (RawHTTPResult, error) {
	var buf []byte
	tmp := make([]byte, 32*1024)
	var readErr error
	for {
		headEnd, sepLen := findHeadEnd(buf)
		complete := false
		if headEnd >= 0 {
			head := buf[:headEnd]
			body := buf[headEnd+sepLen:]
			first, headers := parseHead(head)
			complete = responseBodyComplete(method, rawStatusFromLine(first), headers, body)
			if complete {
				break
			}
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			continue
		}
		if err != nil {
			readErr = err
			break
		}
	}
	res, err := parseRawResponse(buf, method)
	if err != nil && len(buf) == 0 {
		return RawHTTPResult{}, readErrOr(err, readErr)
	}
	if err != nil {
		return RawHTTPResult{}, err
	}
	if readErr != nil && !isEOF(readErr) && !isTimeout(readErr) {
		return res, readErr
	}
	if !res.Truncated && readErr != nil && !isEOF(readErr) {
		res.Truncated = true
	}
	if readErr != nil && isTimeout(readErr) && res.ResponseHead == nil {
		return RawHTTPResult{}, readErr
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
	if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
		return i, 4
	}
	if i := bytes.Index(buf, []byte("\n\n")); i >= 0 {
		return i, 2
	}
	return -1, 0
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
	if strings.EqualFold(method, "HEAD") || status == 204 || status == 304 || (status >= 100 && status < 200) {
		return true
	}
	te := ""
	var clValues []string
	for _, h := range headers {
		switch strings.ToLower(h.Name) {
		case "transfer-encoding":
			if te != "" {
				te += ","
			}
			te += strings.ToLower(h.Value)
		case "content-length":
			clValues = append(clValues, h.Value)
		}
	}
	if strings.Contains(te, "chunked") {
		return chunkedComplete(body)
	}
	if len(clValues) > 0 {
		for _, v := range clValues {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil || n < 0 || int64(len(body)) < n {
				return false
			}
			if int64(len(body)) >= n {
				return true
			}
		}
		return false
	}
	return false
}

func chunkedComplete(body []byte) bool {
	i := 0
	for {
		idx := bytes.Index(body[i:], []byte("\r\n"))
		if idx < 0 {
			idx = bytes.IndexByte(body[i:], '\n')
			if idx < 0 {
				return false
			}
			line := strings.TrimSpace(string(body[i : i+idx]))
			i += idx + 1
			size, err := parseChunkSize(line)
			if err != nil {
				return false
			}
			if size == 0 {
				return bytes.HasPrefix(body[i:], []byte("\r\n")) || bytes.HasPrefix(body[i:], []byte("\n")) || bytes.Contains(body[i:], []byte("\n\n"))
			}
			if int64(len(body)-i) < size {
				return false
			}
			i += int(size)
			continue
		}
		line := strings.TrimSpace(string(body[i : i+idx]))
		i += idx + 2
		size, err := parseChunkSize(line)
		if err != nil {
			return false
		}
		if size == 0 {
			if bytes.HasPrefix(body[i:], []byte("\r\n")) {
				return true
			}
			return bytes.Contains(body[i:], []byte("\r\n\r\n"))
		}
		if int64(len(body)-i) < size+2 {
			return false
		}
		i += int(size)
		if !bytes.HasPrefix(body[i:], []byte("\r\n")) {
			return false
		}
		i += 2
	}
}

func parseChunkSize(line string) (int64, error) {
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	return strconv.ParseInt(strings.TrimSpace(line), 16, 64)
}

// parseRawResponse parses one raw HTTP/1.x response from buf without
// normalizing header lines. The body is the exact bytes after the head.
func parseRawResponse(buf []byte, method string) (RawHTTPResult, error) {
	headEnd, sepLen := findHeadEnd(buf)
	if headEnd < 0 {
		return RawHTTPResult{}, errors.New("incomplete HTTP response head")
	}
	head := buf[:headEnd]
	rawHead := append([]byte(nil), buf[:headEnd+sepLen]...)
	first, headers := parseHead(head)
	fields := strings.Fields(first)
	if len(fields) < 2 || !strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
		return RawHTTPResult{}, fmt.Errorf("malformed HTTP status line")
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		return RawHTTPResult{}, fmt.Errorf("malformed HTTP status code")
	}
	body := append([]byte(nil), buf[headEnd+sepLen:]...)
	if strings.EqualFold(method, "HEAD") || status == 204 || status == 304 || (status >= 100 && status < 200) {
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
	if strings.EqualFold(method, "HEAD") || status == 204 || status == 304 || (status >= 100 && status < 200) {
		return res, nil
	}
	// Determine truncation when the head announced a body that did not arrive.
	te := ""
	var cl int64 = -1
	for _, h := range headers {
		switch strings.ToLower(h.Name) {
		case "transfer-encoding":
			te += "," + strings.ToLower(h.Value)
		case "content-length":
			if cl < 0 {
				if n, err := strconv.ParseInt(strings.TrimSpace(h.Value), 10, 64); err == nil && n >= 0 {
					cl = n
				}
			}
		}
	}
	if strings.Contains(te, "chunked") {
		if !chunkedComplete(res.Body) && !bytes.Contains(res.Body, []byte("0\r\n\r\n")) {
			res.Truncated = true
		}
	} else if cl > 0 && int64(len(res.Body)) < cl {
		res.Truncated = true
	}
	return res, nil
}
