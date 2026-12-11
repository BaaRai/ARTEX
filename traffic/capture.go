package traffic

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// CaptureMarkerUser is the Proxy-Authorization user a sandbox egress proxy
// sends when it chains an allowed request to the recording proxy
// (sandbox.CaptureMarkerUser); the password is the port of the egress proxy's
// direct leg.
//
// The recording proxy has no destination check. For a marked client
// connection it therefore never dials a target itself: every upstream
// connection of that client connection (the CONNECT target, a plain-HTTP
// request, a request inside the intercepted tunnel that names another host, a
// WebSocket) goes through the direct leg at the client's own address, where
// the egress proxy checks, pins and dials it under the task policy. The
// marker can only point the recording proxy back at the peer that sent it, so
// it gives a client no reach it did not have.
const CaptureMarkerUser = "artex-capture"

// captureDirectLeg returns the direct leg named by a Proxy-Authorization
// value from peer, or nil when the value is not the capture marker.
func captureDirectLeg(proxyAuthorization string, peer net.Addr) *url.URL {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return nil
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return nil
	}
	user, pass, _ := strings.Cut(string(dec), ":")
	if user != CaptureMarkerUser {
		return nil
	}
	port, err := strconv.Atoi(pass)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	tcp, ok := peer.(*net.TCPAddr)
	if !ok || tcp.IP == nil || tcp.IP.IsUnspecified() {
		return nil
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(tcp.IP.String(), strconv.Itoa(port))}
}

// markChained records a client connection that carries the capture marker.
// It reports whether the connection is chained.
func (t *Traffic) markChained(c *mproxy.ClientConn, proxyAuthorization string) bool {
	if c == nil || c.Conn == nil {
		return false
	}
	leg := captureDirectLeg(proxyAuthorization, c.Conn.RemoteAddr())
	if leg == nil {
		return false
	}
	t.chained.Store(c.Conn.RemoteAddr().String(), leg)
	return true
}

// directLeg is the direct leg of the client connection req arrived on, nil
// when that connection is not chained. req is the request the proxy received:
// its RemoteAddr is the client connection's peer, inside an intercepted
// tunnel as well.
func (t *Traffic) directLeg(req *http.Request) *url.URL {
	if req == nil {
		return nil
	}
	if v, ok := t.chained.Load(req.RemoteAddr); ok {
		return v.(*url.URL)
	}
	return nil
}
