package fingerprint

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// The tests in this file feed the standard library's exact bytes through
// h2Conn and assert what lands on the wire, using the same synthetic-conn
// style as h2settings_test.go: no TLS, no real transport, deterministic.

// testFrame is one parsed h2 frame, for assertions.
type testFrame struct {
	typ     byte
	flags   byte
	stream  uint32
	payload []byte
}

func parseTestFrames(t *testing.T, b []byte) []testFrame {
	t.Helper()
	var frames []testFrame
	for len(b) > 0 {
		if len(b) < 9 {
			t.Fatalf("truncated frame header: %d bytes left", len(b))
		}
		length := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if len(b) < 9+length {
			t.Fatalf("truncated frame payload: want %d bytes, have %d", 9+length, len(b))
		}
		frames = append(frames, testFrame{
			typ:     b[3],
			flags:   b[4],
			stream:  binary.BigEndian.Uint32(b[5:9]),
			payload: append([]byte(nil), b[9:9+length]...),
		})
		b = b[9+length:]
	}
	return frames
}

// stdlibRequestFields returns a realistic request header set in the order the
// standard library emits it: pseudo-headers as method, scheme, authority,
// path, then the regular headers alphabetically.
func stdlibRequestFields() []hpack.HeaderField {
	return []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "www.example.com"},
		{Name: ":path", Value: "/index.html"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
		{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
		{Name: "accept-language", Value: "en-US,en;q=0.9"},
		{Name: "priority", Value: "u=0, i"},
		{Name: "sec-ch-ua", Value: `"Not?A_Brand";v="8", "Chromium";v="159", "Google Chrome";v="159"`},
		{Name: "sec-ch-ua-mobile", Value: "?0"},
		{Name: "sec-ch-ua-platform", Value: `"Windows"`},
		{Name: "sec-fetch-dest", Value: "document"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-site", Value: "none"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "upgrade-insecure-requests", Value: "1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"},
	}
}

// chromeRequestOrder is the order the fields of stdlibRequestFields must come
// out in, per the capture against Chrome 159.
var chromeRequestOrder = []string{
	":method", ":authority", ":scheme", ":path",
	"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
	"upgrade-insecure-requests", "user-agent", "accept",
	"sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
	"accept-encoding", "accept-language", "priority",
}

// encodeBlockStdlib encodes fields with a fresh hpack encoder, the way the
// standard library's client encoder does for the first request on a connection.
func encodeBlockStdlib(t *testing.T, fields []hpack.HeaderField) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("WriteField(%s): %v", f.Name, err)
		}
	}
	return buf.Bytes()
}

// decodeBlock decodes a header block with a fresh decoder — the server's view.
func decodeBlock(t *testing.T, block []byte) []hpack.HeaderField {
	t.Helper()
	dec := hpack.NewDecoder(hpackInitialTableSize, func(hpack.HeaderField) {})
	fields, err := dec.DecodeFull(block)
	if err != nil {
		t.Fatalf("DecodeFull: %v", err)
	}
	return fields
}

func headersFrame(block []byte, stream uint32) []byte {
	return append(frameHeader(len(block), h2FrameHeaders, h2FlagEndStream|h2FlagEndHeaders, stream), block...)
}

func fieldNames(fields []hpack.HeaderField) []string {
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.Name
	}
	return names
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestH2ConnReordersHeadersChromeOrder writes a first flight plus one
// HEADERS frame encoded the way net/http encodes it, and asserts the emitted
// HEADERS frame carries the fields in Chrome's order.
func TestH2ConnReordersHeadersChromeOrder(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	block := encodeBlockStdlib(t, stdlibRequestFields())
	c.Write(h2FirstFlightGo())
	c.Write(headersFrame(block, 1))

	ff := chromeFirstFlight()
	if !bytes.Equal(got[:len(ff)], ff) {
		t.Fatalf("first flight not rewritten to Chrome's:\n got %x\nwant %x", got[:len(ff)], ff)
	}
	frames := parseTestFrames(t, got[len(ff):])
	if len(frames) != 1 {
		t.Fatalf("want 1 frame after first flight, got %d", len(frames))
	}
	if frames[0].typ != h2FrameHeaders {
		t.Fatalf("want HEADERS frame, got type %d", frames[0].typ)
	}
	if frames[0].flags != h2FlagEndStream|h2FlagEndHeaders {
		t.Errorf("flags = %#x, want %#x", frames[0].flags, h2FlagEndStream|h2FlagEndHeaders)
	}
	if frames[0].stream != 1 {
		t.Errorf("stream = %d, want 1", frames[0].stream)
	}
	want := stdlibRequestFields()
	gotFields := decodeBlock(t, frames[0].payload)
	if !equalStrings(fieldNames(gotFields), chromeRequestOrder) {
		t.Errorf("field order = %v, want %v", fieldNames(gotFields), chromeRequestOrder)
	}
	// Every field must survive the rewrite.
	if len(gotFields) != len(want) {
		t.Fatalf("field count = %d, want %d", len(gotFields), len(want))
	}
}

// TestH2ConnHpackMirrorSync sends two requests on one connection. The second
// block is encoded with the same persistent encoder the standard library uses,
// so it carries indexed references into the table the first request populated.
// The mirror decoder must resolve them, and the dedicated encoder must reuse
// the same table so the re-encoded second block stays compact.
func TestH2ConnHpackMirrorSync(t *testing.T) {
	// Simulate net/http's persistent client encoder: request 2 references
	// request 1's table entries with indexed header field representations.
	var encBuf bytes.Buffer
	enc := hpack.NewEncoder(&encBuf)
	for _, f := range stdlibRequestFields() {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	block1 := append([]byte(nil), encBuf.Bytes()...)
	encBuf.Reset()
	req2 := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "www.example.com"},
		{Name: ":path", Value: "/assets/style.css"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
		{Name: "sec-fetch-dest", Value: "style"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-site", Value: "same-origin"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"},
	}
	for _, f := range req2 {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	block2 := append([]byte(nil), encBuf.Bytes()...)

	var got []byte
	c := newTestH2Conn(&got)
	c.Write(h2FirstFlightGo())
	c.Write(headersFrame(block1, 1))
	c.Write(headersFrame(block2, 5))

	ff := chromeFirstFlight()
	frames := parseTestFrames(t, got[len(ff):])
	if len(frames) != 2 {
		t.Fatalf("want 2 HEADERS frames, got %d", len(frames))
	}
	if frames[0].stream != 1 || frames[1].stream != 5 {
		t.Errorf("streams = %d, %d; want 1, 5", frames[0].stream, frames[1].stream)
	}

	// Server view: decode both blocks sequentially with a fresh decoder.
	dec := hpack.NewDecoder(hpackInitialTableSize, func(hpack.HeaderField) {})
	var all []hpack.HeaderField
	for i, f := range frames {
		fields, err := dec.DecodeFull(f.payload)
		if err != nil {
			t.Fatalf("request %d: DecodeFull: %v", i+1, err)
		}
		all = append(all, fields...)
	}
	if len(all) != len(stdlibRequestFields())+len(req2) {
		t.Fatalf("total fields = %d, want %d", len(all), len(stdlibRequestFields())+len(req2))
	}

	// The mirror must have resolved the indexed references: if it had not,
	// DecodeFull would have failed and the raw block would have passed through.
	// A passed-through block would also not be reordered, so check order too.
	want2 := []string{
		":method", ":authority", ":scheme", ":path",
		"user-agent", "accept", "sec-fetch-site", "sec-fetch-mode",
		"sec-fetch-user", "sec-fetch-dest",
	}
	got2 := all[len(stdlibRequestFields()):]
	if !equalStrings(fieldNames(got2), want2) {
		t.Errorf("request 2 order = %v, want %v", fieldNames(got2), want2)
	}

	// The dedicated encoder reuses request 1's table entries, so the emitted
	// second block must be smaller than a fresh literal encoding of the same
	// fields. A fallback to raw bytes would be larger (indexed refs are the
	// compact form).
	fresh := encodeBlockStdlib(t, req2)
	emitted2 := frames[1].payload
	if len(emitted2) >= len(fresh) {
		t.Errorf("emitted request 2 block = %d bytes, fresh literal encoding = %d bytes; want emitted to be smaller (indexed references)", len(emitted2), len(fresh))
	}
}

// TestH2ConnContinuationSplit splits one header block across a HEADERS frame
// and a CONTINUATION frame and asserts the output is a single HEADERS frame.
func TestH2ConnContinuationSplit(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	block := encodeBlockStdlib(t, stdlibRequestFields())
	split := len(block) / 2
	c.Write(h2FirstFlightGo())
	c.Write(append(frameHeader(split, h2FrameHeaders, h2FlagEndStream, 1), block[:split]...))
	c.Write(append(frameHeader(len(block)-split, h2FrameContinuation, h2FlagEndHeaders, 1), block[split:]...))

	ff := chromeFirstFlight()
	frames := parseTestFrames(t, got[len(ff):])
	if len(frames) != 1 {
		t.Fatalf("want 1 coalesced HEADERS frame, got %d", len(frames))
	}
	if frames[0].typ != h2FrameHeaders {
		t.Fatalf("want HEADERS frame, got type %d", frames[0].typ)
	}
	// The coalesced frame carries both flags: END_STREAM from the original
	// HEADERS frame, END_HEADERS because it is now the whole block.
	if frames[0].flags != h2FlagEndStream|h2FlagEndHeaders {
		t.Errorf("flags = %#x, want %#x", frames[0].flags, h2FlagEndStream|h2FlagEndHeaders)
	}
	gotFields := decodeBlock(t, frames[0].payload)
	if !equalStrings(fieldNames(gotFields), chromeRequestOrder) {
		t.Errorf("field order = %v, want %v", fieldNames(gotFields), chromeRequestOrder)
	}
}

// TestH2ConnScanReadTableSize feeds a server SETTINGS frame with
// HEADER_TABLE_SIZE = 65536 through the read scanner and asserts both shapers
// are created and the dedicated encoder adopts the new bound, exactly like the
// standard library applies the same setting to its own encoder.
func TestH2ConnScanReadTableSize(t *testing.T) {
	c := &h2Conn{}
	settings := append(frameHeader(6, h2FrameSettings, 0, 0),
		0x00, 0x01, // HEADER_TABLE_SIZE
		0x00, 0x01, 0x00, 0x00, // 65536
	)
	// Embed it behind a DATA frame to prove mid-stream scanning works.
	data := append(frameHeader(5, 0x00, h2FlagEndStream, 1), []byte("hello")...)
	c.scanRead(append(data, settings...))
	if c.hdrDec == nil || c.hdrEnc == nil {
		t.Fatal("scanRead did not create the HPACK shapers")
	}
	// The encoder adopted the larger bound: two 3000-byte fields both fit
	// (6000 < 65536), so repeating the first one encodes as a compact indexed
	// reference. With the default 4096 bound the second insert would evict the
	// first and the repeat would cost ~3000 bytes instead.
	long := hpack.HeaderField{Name: "x-long", Value: string(bytes.Repeat([]byte("v"), 3000))}
	long2 := hpack.HeaderField{Name: "x-other", Value: string(bytes.Repeat([]byte("w"), 3000))}
	c.hdrBuf.Reset()
	if err := c.hdrEnc.WriteField(long); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	if err := c.hdrEnc.WriteField(long2); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	c.hdrBuf.Reset()
	if err := c.hdrEnc.WriteField(long); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	if c.hdrBuf.Len() > 10 {
		t.Errorf("repeat field took %d bytes, want a compact indexed reference (< 10)", c.hdrBuf.Len())
	}
}

// TestH2ConnScanBufReset verifies the read scanner drops its buffer when no
// frame structure appears within 64 KiB, so a non-h2 connection cannot make it
// grow without bound.
func TestH2ConnScanBufReset(t *testing.T) {
	c := &h2Conn{}
	c.scanRead(bytes.Repeat([]byte{0xFF}, scanBufLimit+1024))
	if len(c.scanBuf) != 0 {
		t.Errorf("scanBuf = %d bytes after reset, want 0", len(c.scanBuf))
	}
}

// TestH2ConnDataPassthrough verifies DATA frames are copied through untouched.
func TestH2ConnDataPassthrough(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	c.Write(h2FirstFlightGo())
	const payload = "hello"
	data := append(frameHeader(len(payload), 0x00, h2FlagEndStream, 1), payload...)
	c.Write(data)

	ff := chromeFirstFlight()
	frames := parseTestFrames(t, got[len(ff):])
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if frames[0].typ != 0x00 {
		t.Fatalf("want DATA frame (type 0), got type %d", frames[0].typ)
	}
	if string(frames[0].payload) != payload {
		t.Errorf("payload = %q, want %q", frames[0].payload, payload)
	}
}
