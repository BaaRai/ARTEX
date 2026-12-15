package fingerprint

import (
	"encoding/binary"
	"sort"

	"golang.org/x/net/http2/hpack"
)

// The h2 first flight (h2settings.go) is only half the story. The header block
// itself gives a Go client away just as much: the bundled http2 stack emits the
// pseudo-headers as :method, :scheme, :authority, :path and sorts the regular
// headers alphabetically, while Chrome sends :method, :authority, :scheme,
// :path followed by sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform,
// upgrade-insecure-requests, user-agent, accept, the sec-fetch-* family,
// referer, accept-encoding, accept-language, cookie and priority — captured
// against Chrome 159 with cmd/h2capture. Servers fingerprint that ordering
// directly off the wire.
//
// h2Conn therefore decodes every HEADERS frame the standard library writes,
// reorders the fields into Chrome's order and re-encodes them with a dedicated
// hpack.Encoder. Two HPACK states keep the connection consistent:
//
//   - the mirror decoder sees exactly the bytes the standard library's encoder
//     wrote, so its dynamic table stays in lockstep with that encoder; indexed
//     references from later requests on the same connection resolve correctly;
//   - the dedicated encoder's table tracks what actually goes on the wire,
//     which is what the server's decoder sees.
//
// The read direction is watched too: when the server sends a
// SETTINGS_HEADER_TABLE_SIZE, both the mirror decoder and the dedicated
// encoder adopt the new bound, exactly like the standard library does for its
// own encoder (net/http transport.go applies the same setting to cc.henc).

const (
	h2FrameHeaders      = 0x01
	h2FrameContinuation = 0x09
)

const (
	h2FlagEndStream  = 0x1
	h2FlagEndHeaders = 0x4
	// h2MaxFrameSize is the RFC 7540 default; larger header blocks are split
	// across CONTINUATION frames.
	h2MaxFrameSize = 16384
	// hpackInitialTableSize is the dynamic table size hpack.NewEncoder starts
	// with — the same bound the standard library's client encoder begins at.
	hpackInitialTableSize = 4096
	// settingHeaderTableSize is the SETTINGS parameter (id 1) that tells the
	// peer how large its dynamic table may be.
	settingHeaderTableSize = 0x1
	// scanBufLimit bounds the read-direction frame scanner. Real h2 frames are
	// at most 16 KiB by default, so a well-formed stream never holds this much;
	// a non-h2 connection would otherwise pile up megabytes of unframed body.
	scanBufLimit = 64 * 1024
)

// chromeHeaderRank returns the position of name in the order Chrome emits
// header fields on a page navigation. Names outside the table keep their
// relative order after the known ones.
func chromeHeaderRank(name string) int {
	switch name {
	case ":method":
		return 0
	case ":authority":
		return 1
	case ":scheme":
		return 2
	case ":path":
		return 3
	case "sec-ch-ua":
		return 4
	case "sec-ch-ua-mobile":
		return 5
	case "sec-ch-ua-platform":
		return 6
	case "upgrade-insecure-requests":
		return 7
	case "user-agent":
		return 8
	case "accept":
		return 9
	case "sec-fetch-site":
		return 10
	case "sec-fetch-mode":
		return 11
	case "sec-fetch-user":
		return 12
	case "sec-fetch-dest":
		return 13
	case "referer":
		return 14
	case "accept-encoding":
		return 15
	case "accept-language":
		return 16
	case "cookie":
		return 17
	case "priority":
		return 18
	default:
		return 1000
	}
}

// reorderChromeHeaders sorts fields into the order Chrome sends them. The sort
// is stable, so fields of equal rank keep the order the standard library
// produced.
func reorderChromeHeaders(fields []hpack.HeaderField) []hpack.HeaderField {
	if len(fields) < 2 {
		return fields
	}
	out := make([]hpack.HeaderField, len(fields))
	copy(out, fields)
	sort.SliceStable(out, func(i, j int) bool {
		return chromeHeaderRank(out[i].Name) < chromeHeaderRank(out[j].Name)
	})
	return out
}

// headerShapers lazily creates the mirror decoder and the dedicated encoder on
// first use, so connections that never send a HEADERS frame pay nothing.
func (c *h2Conn) headerShapers() {
	if c.hdrDec == nil {
		c.hdrDec = hpack.NewDecoder(hpackInitialTableSize, func(hpack.HeaderField) {})
		c.hdrEnc = hpack.NewEncoder(&c.hdrBuf)
	}
}

// noteTableSize mirrors a SETTINGS_HEADER_TABLE_SIZE update from the server.
// The standard library applies the same value to its own encoder, so the
// mirror decoder and the dedicated encoder stay in step with it. Both bounds
// have to be lifted explicitly: the decoder rejects inline table size updates
// above the bound it was created with, and the encoder clamps the table size
// with a separate limit (4096 by default) — without lifting them the new value
// is silently truncated or rejected.
func (c *h2Conn) noteTableSize(v uint32) {
	c.headerShapers()
	c.hdrDec.SetAllowedMaxDynamicTableSize(v)
	c.hdrDec.SetMaxDynamicTableSize(v)
	c.hdrEnc.SetMaxDynamicTableSizeLimit(v)
	c.hdrEnc.SetMaxDynamicTableSize(v)
}

// Read shadows the promoted tlsStateConn.Read so the read direction can watch
// for the server's SETTINGS frames. Everything else is promoted unchanged.
func (c *h2Conn) Read(b []byte) (int, error) {
	n, err := c.tlsStateConn.Read(b)
	if n > 0 {
		c.scanRead(b[:n])
	}
	return n, err
}

// scanRead walks the read buffer as h2 frames and picks up
// SETTINGS_HEADER_TABLE_SIZE values. It is deliberately dumb: any byte stream
// is fine here, because the mirror decoder and the dedicated encoder only
// matter once the write direction has seen the preface.
func (c *h2Conn) scanRead(p []byte) {
	c.scanBuf = append(c.scanBuf, p...)
	for len(c.scanBuf) >= 9 {
		length := int(c.scanBuf[0])<<16 | int(c.scanBuf[1])<<8 | int(c.scanBuf[2])
		if len(c.scanBuf) < 9+length {
			break
		}
		if c.scanBuf[3] == h2FrameSettings {
			c.scanSettings(c.scanBuf[9 : 9+length])
		}
		c.scanBuf = c.scanBuf[9+length:]
	}
	if len(c.scanBuf) > scanBufLimit {
		// No frame structure in 64 KiB: this is probably not HTTP/2, or sync
		// was lost. SETTINGS frames are small and arrive early, so dropping the
		// buffer costs nothing on real h2 connections.
		c.scanBuf = c.scanBuf[:0]
	}
}

// scanSettings extracts HEADER_TABLE_SIZE values from a SETTINGS payload.
func (c *h2Conn) scanSettings(payload []byte) {
	for len(payload) >= 6 {
		if binary.BigEndian.Uint16(payload[0:2]) == settingHeaderTableSize {
			c.noteTableSize(binary.BigEndian.Uint32(payload[2:6]))
		}
		payload = payload[6:]
	}
}

// processNext rewrites the next frame off the buffer. Non-HEADERS frames pass
// through untouched. A HEADERS frame is collected together with any following
// CONTINUATION frames, its block decoded with the mirror decoder, reordered and
// re-encoded with the dedicated encoder. It returns false — leaving the bytes
// buffered — when the buffer does not yet hold a complete frame.
func (c *h2Conn) processNext() bool {
	const headerLen = 9
	if len(c.buf) < headerLen {
		return false
	}
	length := int(c.buf[0])<<16 | int(c.buf[1])<<8 | int(c.buf[2])
	typ := c.buf[3]
	total := headerLen + length
	if len(c.buf) < total {
		// Incomplete frame. A HEADERS frame leaves the connection waiting for
		// its CONTINUATION frames, so flush must hold the buffered bytes back.
		c.hdrPending = typ == h2FrameHeaders
		return false
	}
	if typ != h2FrameHeaders {
		c.hdrPending = false
		c.out = append(c.out, c.buf[:total]...)
		c.buf = c.buf[total:]
		return true
	}
	flags := c.buf[4]
	streamID := binary.BigEndian.Uint32(c.buf[5:9])
	block := make([]byte, 0, total-headerLen)
	block = append(block, c.buf[headerLen:total]...)
	endHeaders := flags&h2FlagEndHeaders != 0
	endStream := flags&h2FlagEndStream != 0
	off := total
	for !endHeaders {
		if len(c.buf) < off+headerLen {
			c.hdrPending = true
			return false
		}
		clen := int(c.buf[off])<<16 | int(c.buf[off+1])<<8 | int(c.buf[off+2])
		if c.buf[off+3] != h2FrameContinuation {
			// Anything other than CONTINUATION: treat the block as complete.
			endHeaders = true
			break
		}
		if len(c.buf) < off+headerLen+clen {
			c.hdrPending = true
			return false
		}
		block = append(block, c.buf[off+headerLen:off+headerLen+clen]...)
		endHeaders = c.buf[off+4]&h2FlagEndHeaders != 0
		off += headerLen + clen
	}
	c.hdrPending = false
	c.buf = c.buf[off:]
	c.rewriteHeaders(block, endStream, streamID)
	return true
}

// rewriteHeaders decodes a header block with the mirror decoder, reorders the
// fields and re-encodes them with the dedicated encoder. On any failure the
// original bytes pass through unshaped.
func (c *h2Conn) rewriteHeaders(block []byte, endStream bool, streamID uint32) {
	c.headerShapers()
	fields, err := c.hdrDec.DecodeFull(block)
	if err != nil {
		// The standard library always writes valid HPACK; nothing here should
		// fail in practice. Fall back to the raw bytes.
		c.out = append(c.out, buildHeadersFrames(block, endStream, streamID)...)
		return
	}
	fields = reorderChromeHeaders(fields)
	c.hdrBuf.Reset()
	for _, f := range fields {
		if err := c.hdrEnc.WriteField(f); err != nil {
			return
		}
	}
	c.out = append(c.out, buildHeadersFrames(c.hdrBuf.Bytes(), endStream, streamID)...)
}

// buildHeadersFrames frames a header block as HEADERS, split across
// CONTINUATION frames when it exceeds the default 16 KiB frame size.
func buildHeadersFrames(block []byte, endStream bool, streamID uint32) []byte {
	var out []byte
	first := true
	for len(block) > 0 {
		n := len(block)
		if n > h2MaxFrameSize {
			n = h2MaxFrameSize
		}
		typ := byte(h2FrameHeaders)
		if !first {
			typ = h2FrameContinuation
		}
		var flags byte
		if first && endStream {
			flags |= h2FlagEndStream
		}
		if n == len(block) {
			flags |= h2FlagEndHeaders
		}
		out = append(out, frameHeader(n, typ, flags, streamID)...)
		out = append(out, block[:n]...)
		block = block[n:]
		first = false
	}
	return out
}

// frameHeader builds a 9-byte h2 frame header.
func frameHeader(length int, typ, flags byte, streamID uint32) []byte {
	h := make([]byte, 9)
	h[0] = byte(length >> 16)
	h[1] = byte(length >> 8)
	h[2] = byte(length)
	h[3] = typ
	h[4] = flags
	binary.BigEndian.PutUint32(h[5:9], streamID)
	return h
}
