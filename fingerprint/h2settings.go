package fingerprint

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/net/http2/hpack"
)

// The h2 first flight a real Chrome sends, verified against Chromium source
// (net/spdy/spdy_session.cc SendInitialData + the quiche defaults) and against a
// captured Chrome 151 connection (JA4+H2):
//
//	SETTINGS:      1:65536  (HEADER_TABLE_SIZE)
//	               2:0      (ENABLE_PUSH)
//	               4:6291456 (INITIAL_WINDOW_SIZE)
//	               6:262144  (MAX_HEADER_LIST_SIZE)
//	WINDOW_UPDATE: stream 0, increment 15663105 (15 MiB − 64 KiB)
//
// The Go standard library sends a different first flight — SETTINGS
// {2:0, 4:4 MiB, 5:1048576, 6:10 MiB} plus a WINDOW_UPDATE with a 2^30
// increment — and fingerprinting services use exactly that difference to tell Go
// apart from a browser. h2Conn rewrites the first SETTINGS and WINDOW_UPDATE
// frames of a connection so the bytes on the wire match Chrome's.
//
// Only the first flight is touched. Everything after it passes through, so the
// connection behaves like any other h2 connection once established. The rewrite
// is cosmetic for flow control: Chrome's advertised windows are only slightly
// different from Go's, and the server decides how much to send from the
// advertised value, so a Go client that sees Chrome's numbers simply receives
// within the same bounds.
//
// The header block itself is shaped in h2headers.go: field order, and keeping
// the HPACK dynamic tables of the standard library's encoder, a mirror decoder
// and a dedicated encoder in sync.

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// chromeSettingsPayload is Chrome's SETTINGS payload: four settings, 24 bytes,
// in the order Chrome emits them.
var chromeSettingsPayload = [24]byte{
	0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // HEADER_TABLE_SIZE  = 65536
	0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // ENABLE_PUSH        = 0
	0x00, 0x04, 0x00, 0x60, 0x00, 0x00, // INITIAL_WINDOW_SIZE = 6291456
	0x00, 0x06, 0x00, 0x04, 0x00, 0x00, // MAX_HEADER_LIST_SIZE = 262144
}

// chromeWindowUpdateIncrement is the WINDOW_UPDATE increment Chrome sends right
// after its SETTINGS: 15663105 = 15 MiB − 64 KiB, raising the connection window
// above the RFC 7540 default of 65535.
const chromeWindowUpdateIncrement = 15663105

// h2 frame types involved in the first flight.
const (
	h2FrameSettings     = 0x04
	h2FrameWindowUpdate = 0x08
)

// h2Conn states of the first-flight rewrite.
const (
	h2StagePreface = iota
	h2StageSettings
	h2StageWindowUpdate
	h2StageDone
)

// h2Conn wraps a TLS connection and rewrites the h2 first flight so it matches
// what a real browser sends. It is returned in place of tlsStateConn from both
// Transport's DialTLSContext and UpstreamTLS, so every egress path — direct,
// SOCKS5, HTTP proxy and the recording proxy's re-origination — gets the same
// treatment.
//
// The connection still satisfies net.Conn, and keeps the connectionStater and
// handshaker methods net/http looks for, because everything is promoted from the
// embedded tlsStateConn; Write and Read are the only overridden methods.
type h2Conn struct {
	tlsStateConn
	stage int    // one of the h2Stage* constants
	buf   []byte // bytes received but not yet processed
	out   []byte // rewritten bytes, emitted in one write
	err   error  // first error surfaced by the inner connection
	// hdrDec mirrors every block the standard library's encoder wrote, so its
	// dynamic table stays in step with that encoder. hdrEnc re-encodes the
	// reordered fields; hdrBuf is its output buffer. Both are created lazily by
	// headerShapers. scanBuf watches the read direction for SETTINGS frames.
	hdrDec  *hpack.Decoder
	hdrEnc  *hpack.Encoder
	hdrBuf  bytes.Buffer
	scanBuf []byte
	// hdrPending is true while a HEADERS frame waits for its CONTINUATION
	// frames: the bytes in buf belong to that frame and flush must not emit
	// them raw.
	hdrPending bool
	// write overrides where bytes go; nil means the embedded tlsStateConn. A
	// test sets it to capture the rewritten bytes without a real TLS handshake.
	write func([]byte) (int, error)
}

// emit sends bytes to the inner connection, or to the test hook when one is set.
func (c *h2Conn) emit(b []byte) (int, error) {
	if c.write != nil {
		return c.write(b)
	}
	return c.tlsStateConn.Write(b)
}

// Write buffers what the standard library wrote, rewrites the first flight and
// every HEADERS frame that follows, and emits the result in one coalesced write.
// Buffering the first flight and emitting it in one go also matches Chrome, which
// sends its first flight as a single coalesced segment.
func (c *h2Conn) Write(b []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	c.buf = append(c.buf, b...)
	c.drain()
	return len(b), c.err
}

// drain processes as much of the buffer as the state machine can, emitting
// rewritten frames to the inner connection. It stops when it needs more bytes to
// complete a frame, leaving them buffered for the next Write.
func (c *h2Conn) drain() {
	for c.stage != h2StageDone {
		switch c.stage {
		case h2StagePreface:
			if len(c.buf) < len(h2Preface) {
				return
			}
			if string(c.buf[:len(h2Preface)]) == h2Preface {
				c.out = append(c.out, h2Preface...)
				c.buf = c.buf[len(h2Preface):]
				c.stage = h2StageSettings
			} else {
				// Not h2 (HTTP/1.1 or anything else): pass everything through.
				c.stage = h2StageDone
			}
		case h2StageSettings:
			if !c.consumeFrame(h2FrameSettings) {
				return
			}
			c.stage = h2StageWindowUpdate
		case h2StageWindowUpdate:
			if !c.consumeFrame(h2FrameWindowUpdate) {
				return
			}
			c.stage = h2StageDone
		}
	}
	c.rewriteFrames()
	c.flush()
}

// rewriteFrames rewrites every complete HEADERS frame left in the buffer after
// the first flight. It stops at the first incomplete frame, leaving it buffered
// for the next Write.
func (c *h2Conn) rewriteFrames() {
	for c.err == nil && len(c.buf) > 0 {
		if !c.processNext() {
			return
		}
	}
}

// consumeFrame parses one frame off the buffer and emits it, rewriting it when
// its type matches wantType. It returns false — leaving the bytes buffered — when
// the buffer does not yet hold a complete frame. A frame of any other type is
// passed through unchanged, so an unexpected first flight still works.
func (c *h2Conn) consumeFrame(wantType byte) bool {
	const headerLen = 9
	if len(c.buf) < headerLen {
		return false
	}
	length := int(c.buf[0])<<16 | int(c.buf[1])<<8 | int(c.buf[2])
	typ := c.buf[3]
	total := headerLen + length
	if len(c.buf) < total {
		return false
	}
	frame := c.buf[:total]
	if typ == wantType {
		frame = c.rewriteFrame(typ, frame)
	}
	c.buf = c.buf[total:]
	c.out = append(c.out, frame...)
	return true
}

// rewriteFrame returns the frame with its payload replaced by Chrome's. The
// header (and therefore the flags and stream) is kept as-is; only the settings
// payload or the window increment changes.
func (c *h2Conn) rewriteFrame(typ byte, frame []byte) []byte {
	switch typ {
	case h2FrameSettings:
		out := make([]byte, 9+len(chromeSettingsPayload))
		copy(out, frame[:9])
		copy(out[9:], chromeSettingsPayload[:])
		// The payload length is fixed at 24 bytes for Chrome's settings.
		out[0], out[1], out[2] = 0x00, 0x00, byte(len(chromeSettingsPayload))
		return out
	case h2FrameWindowUpdate:
		if len(frame) < 13 {
			return frame
		}
		out := make([]byte, len(frame))
		copy(out, frame)
		binary.BigEndian.PutUint32(out[9:13], chromeWindowUpdateIncrement)
		return out
	}
	return frame
}

// flush emits the accumulated rewritten first flight together with any
// remaining buffered bytes in a single write, so the server sees one coalesced
// segment like a real browser instead of several TLS records.
func (c *h2Conn) flush() {
	if c.hdrPending {
		// A HEADERS frame is waiting for its CONTINUATION frames; the bytes in
		// buf belong to it and must not go out raw. Only what the state machine
		// already completed goes out.
		if len(c.out) == 0 {
			return
		}
	} else if len(c.out) == 0 && len(c.buf) == 0 {
		return
	}
	all := c.out
	if !c.hdrPending && len(c.buf) > 0 {
		all = append(all, c.buf...)
	}
	if _, err := c.emit(all); err != nil {
		if c.err == nil {
			c.err = err
		}
	}
	c.out = c.out[:0]
	if !c.hdrPending {
		c.buf = c.buf[:0]
	}
}
