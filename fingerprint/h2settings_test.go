package fingerprint

import "testing"

// h2FirstFlightGo builds a realistic Go http2 client first flight: the
// connection preface, a SETTINGS frame, and a WINDOW_UPDATE frame. The exact
// settings values do not matter to the rewrite — the payload is replaced — but
// the frame layout does, and this mirrors what net/http's bundled http2 sends.
func h2FirstFlightGo() []byte {
	settings := []byte{
		0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // len 24, SETTINGS, stream 0
		0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // ENABLE_PUSH = 0
		0x00, 0x04, 0x00, 0x40, 0x00, 0x00, // INITIAL_WINDOW_SIZE = 4 MiB
		0x00, 0x05, 0x00, 0x10, 0x00, 0x00, // MAX_CONCURRENT_STREAMS = 1 MiB
		0x00, 0x06, 0x00, 0xA0, 0x00, 0x00, // MAX_HEADER_LIST_SIZE = 10 MiB
	}
	windowUpdate := []byte{
		0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // len 4, WINDOW_UPDATE, stream 0
		0x40, 0x00, 0x00, 0x00, // increment 2^30
	}
	return append([]byte(h2Preface), append(settings, windowUpdate...)...)
}

// chromeFirstFlight is the first flight a real Chrome sends, used as the
// expected output of the rewrite.
func chromeFirstFlight() []byte {
	settings := append([]byte{
		0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
	}, chromeSettingsPayload[:]...)
	windowUpdate := []byte{
		0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0xEF, 0x00, 0x01, // increment 15663105 = 15 MiB − 64 KiB
	}
	return append([]byte(h2Preface), append(settings, windowUpdate...)...)
}

// newTestH2Conn returns an h2Conn whose emitted bytes are captured in *out.
func newTestH2Conn(out *[]byte) *h2Conn {
	return &h2Conn{write: func(b []byte) (int, error) {
		*out = append(*out, b...)
		return len(b), nil
	}}
}

func TestH2ConnRewritesFirstFlightToChrome(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	if _, err := c.Write(h2FirstFlightGo()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if c.stage != h2StageDone {
		t.Fatalf("stage = %d, want done", c.stage)
	}
	if want := chromeFirstFlight(); string(got) != string(want) {
		t.Errorf("rewritten first flight mismatch:\n got  %x\n want %x", got, want)
	}
}

func TestH2ConnPassesThroughNonH2(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\n\r\n")
	if _, err := c.Write(req); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if string(got) != string(req) {
		t.Errorf("HTTP/1.1 request not passed through:\n got  %q\n want %q", got, req)
	}
}

func TestH2ConnHandlesSplitFirstFlight(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	input := h2FirstFlightGo()
	half := len(input) / 2
	if _, err := c.Write(input[:half]); err != nil {
		t.Fatalf("Write first half: %v", err)
	}
	if _, err := c.Write(input[half:]); err != nil {
		t.Fatalf("Write second half: %v", err)
	}
	if want := chromeFirstFlight(); string(got) != string(want) {
		t.Errorf("split-write rewrite mismatch:\n got  %x\n want %x", got, want)
	}
}

// TestH2ConnSettingsOnlyFirstFlight covers a server that sends SETTINGS without
// a following WINDOW_UPDATE: the SETTINGS is still rewritten and the next frame
// passes through untouched.
func TestH2ConnSettingsOnlyFirstFlight(t *testing.T) {
	var got []byte
	c := newTestH2Conn(&got)
	// SETTINGS frame only, followed by a HEADERS frame.
	settings := []byte{
		0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x04, 0x00, 0x40, 0x00, 0x00,
		0x00, 0x05, 0x00, 0x10, 0x00, 0x00,
		0x00, 0x06, 0x00, 0xA0, 0x00, 0x00,
	}
	headers := []byte{0x00, 0x00, 0x01, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01, 0x88} // a HEADERS frame
	input := append([]byte(h2Preface), append(settings, headers...)...)
	if _, err := c.Write(input); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Expected: preface + Chrome SETTINGS + the HEADERS frame unchanged.
	wantSettings := append([]byte{
		0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
	}, chromeSettingsPayload[:]...)
	want := append([]byte(h2Preface), append(wantSettings, headers...)...)
	if string(got) != string(want) {
		t.Errorf("settings-only rewrite mismatch:\n got  %x\n want %x", got, want)
	}
}
