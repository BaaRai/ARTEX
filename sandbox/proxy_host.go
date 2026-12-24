package sandbox

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// wireHostContextKey carries the per-connection hostCaptureConn on request
// contexts so EgressProxy.ServeHTTP can recover the client's original wire Host
// header after Go's net/http.ReadRequest overwrites r.Host with r.URL.Host and
// deletes Header["Host"] for absolute-URI proxy requests.
type wireHostContextKey struct{}

// maxCapturedHeaderBytes bounds the request header bytes hostCaptureConn will
// buffer before falling back to passthrough so net/http can return 431.
const maxCapturedHeaderBytes = http.DefaultMaxHeaderBytes + 4096

type capturedRequestHost struct {
	host       string
	closeAfter bool
}

type hostCaptureState int

const (
	hcStateHead hostCaptureState = iota
	hcStateBody
	hcStatePassthrough
)

type hostCaptureListener struct {
	net.Listener
}

func newHostCaptureListener(ln net.Listener) net.Listener {
	return &hostCaptureListener{Listener: ln}
}

func (l *hostCaptureListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newHostCaptureConn(c), nil
}

func hostCaptureConnContext(ctx context.Context, c net.Conn) context.Context {
	if hc, ok := c.(*hostCaptureConn); ok {
		return context.WithValue(ctx, wireHostContextKey{}, hc)
	}
	return ctx
}

func popCapturedRequestHost(ctx context.Context) capturedRequestHost {
	hc, ok := ctx.Value(wireHostContextKey{}).(*hostCaptureConn)
	if !ok || hc == nil {
		return capturedRequestHost{}
	}
	return hc.popRequestHost()
}

// hostCaptureConn observes each HTTP/1.x request head on the wire before
// net/http.ReadRequest consumes it, passing the exact unmodified bytes to
// net/http while queueing the raw Host header for absolute-URI proxy requests.
//
// Bodyless requests stay in head-scanning mode immediately after their header
// block, and requests with a single unambiguous Content-Length return to
// head-scanning mode as soon as those exact body bytes are read, so keep-alive
// and pipelined requests stay aligned even when net/http starts background
// reads. CONNECT tunnels and requests with Transfer-Encoding or ambiguous
// framing switch to passthrough; the latter also ask the handler to close the
// connection after responding so framing stays solely with net/http.
type hostCaptureConn struct {
	net.Conn

	state         hostCaptureState
	headBuf       []byte
	pendingOut    []byte
	bodyRemaining int64
	extra         []byte

	mu    sync.Mutex
	queue []capturedRequestHost
}

func newHostCaptureConn(c net.Conn) *hostCaptureConn {
	return &hostCaptureConn{Conn: c, state: hcStateHead}
}

// CloseWrite forwards TCP half-close after http.Hijacker hands this connection
// to relayBidirectional for CONNECT tunnels.
func (c *hostCaptureConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *hostCaptureConn) pushRequestHost(h capturedRequestHost) {
	c.mu.Lock()
	c.queue = append(c.queue, h)
	c.mu.Unlock()
}

func (c *hostCaptureConn) popRequestHost() capturedRequestHost {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 {
		return capturedRequestHost{}
	}
	h := c.queue[0]
	c.queue = c.queue[1:]
	return h
}

func (c *hostCaptureConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(c.pendingOut) > 0 {
			n := copy(p, c.pendingOut)
			c.pendingOut = c.pendingOut[n:]
			if len(c.pendingOut) == 0 {
				c.pendingOut = nil
			}
			return n, nil
		}

		if c.state == hcStatePassthrough {
			if len(c.extra) > 0 {
				n := copy(p, c.extra)
				c.extra = c.extra[n:]
				if len(c.extra) == 0 {
					c.extra = nil
				}
				return n, nil
			}
			return c.Conn.Read(p)
		}

		if c.state == hcStateBody {
			if c.bodyRemaining <= 0 {
				c.state = hcStateHead
				continue
			}
			limit := p
			if int64(len(limit)) > c.bodyRemaining {
				limit = p[:c.bodyRemaining]
			}
			if len(c.extra) > 0 {
				n := copy(limit, c.extra)
				c.extra = c.extra[n:]
				if len(c.extra) == 0 {
					c.extra = nil
				}
				c.bodyRemaining -= int64(n)
				if c.bodyRemaining == 0 {
					c.state = hcStateHead
				}
				return n, nil
			}
			n, err := c.Conn.Read(limit)
			c.bodyRemaining -= int64(n)
			if c.bodyRemaining == 0 {
				c.state = hcStateHead
			}
			return n, err
		}

		// hcStateHead: accumulate until the blank line ending the request head.
		if len(c.extra) > 0 {
			c.headBuf = append(c.headBuf, c.extra...)
			c.extra = nil
		}
		if end, ok := findHTTPHeadEnd(c.headBuf); ok {
			c.completeHead(end)
			continue
		}
		if len(c.headBuf) > maxCapturedHeaderBytes {
			c.pushRequestHost(capturedRequestHost{closeAfter: true})
			c.pendingOut = c.headBuf
			c.headBuf = nil
			c.state = hcStatePassthrough
			continue
		}

		var tmp [4096]byte
		n, err := c.Conn.Read(tmp[:])
		if n > 0 {
			c.headBuf = append(c.headBuf, tmp[:n]...)
		}
		if end, ok := findHTTPHeadEnd(c.headBuf); ok {
			c.completeHead(end)
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return 0, err
			}
			if len(c.headBuf) > 0 {
				c.pendingOut = c.headBuf
				c.headBuf = nil
				c.state = hcStatePassthrough
				continue
			}
			return 0, err
		}
	}
}

func (c *hostCaptureConn) completeHead(end int) {
	head := c.headBuf[:end]
	if end < len(c.headBuf) {
		c.extra = append([]byte(nil), c.headBuf[end:]...)
	}
	c.pendingOut = append([]byte(nil), head...)
	c.headBuf = nil

	meta, nextState, bodyRem := parseRequestHeadMeta(head)
	c.pushRequestHost(meta)
	c.state = nextState
	c.bodyRemaining = bodyRem
}

// findHTTPHeadEnd returns the byte offset immediately after the blank line
// terminating an HTTP request header block, handling both CRLF and LF line
// endings. An empty leading line terminates immediately so net/http can reject
// it with 400 rather than waiting for ReadHeaderTimeout.
func findHTTPHeadEnd(buf []byte) (int, bool) {
	i := 0
	for i < len(buf) {
		nl := bytes.IndexByte(buf[i:], '\n')
		if nl < 0 {
			return 0, false
		}
		line := buf[i : i+nl]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		i += nl + 1
		if len(line) == 0 {
			return i, true
		}
	}
	return 0, false
}

func parseRequestHeadMeta(head []byte) (capturedRequestHost, hostCaptureState, int64) {
	nl := bytes.IndexByte(head, '\n')
	if nl < 0 {
		return capturedRequestHost{closeAfter: true}, hcStatePassthrough, 0
	}
	reqLine := trimCR(string(head[:nl]))
	i := nl + 1

	method, rest, ok := strings.Cut(reqLine, " ")
	if !ok {
		return capturedRequestHost{closeAfter: true}, hcStatePassthrough, 0
	}
	target, _, ok := strings.Cut(rest, " ")
	if !ok {
		return capturedRequestHost{closeAfter: true}, hcStatePassthrough, 0
	}
	if method == http.MethodConnect {
		return capturedRequestHost{}, hcStatePassthrough, 0
	}

	isAbsHTTP := len(target) > len("http://") && strings.EqualFold(target[:len("http://")], "http://") ||
		len(target) > len("https://") && strings.EqualFold(target[:len("https://")], "https://")

	var (
		rawHost          string
		hostCount        int
		hasTE            bool
		hasCL            bool
		contentLength    int64
		ambiguousFraming bool
	)

	for i < len(head) {
		nl := bytes.IndexByte(head[i:], '\n')
		if nl < 0 {
			break
		}
		line := trimCR(string(head[i : i+nl]))
		i += nl + 1
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			ambiguousFraming = true
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			ambiguousFraming = true
			continue
		}
		val = strings.Trim(val, " \t")
		switch {
		case strings.EqualFold(name, "Host"):
			hostCount++
			if hostCount == 1 {
				rawHost = val
			} else {
				rawHost = ""
			}
		case strings.EqualFold(name, "Transfer-Encoding"):
			hasTE = true
		case strings.EqualFold(name, "Content-Length"):
			cl, ok := parseStrictContentLength(val)
			if !ok {
				ambiguousFraming = true
			} else if !hasCL {
				hasCL = true
				contentLength = cl
			} else if cl != contentLength {
				ambiguousFraming = true
			}
		}
	}

	var meta capturedRequestHost
	if isAbsHTTP && hostCount == 1 && !ambiguousFraming {
		meta.host = rawHost
	}
	if hasTE || ambiguousFraming {
		meta.closeAfter = true
		return meta, hcStatePassthrough, 0
	}
	if hasCL && contentLength > 0 {
		return meta, hcStateBody, contentLength
	}
	return meta, hcStateHead, 0
}

func trimCR(s string) string {
	return strings.TrimSuffix(s, "\r")
}

func parseStrictContentLength(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
