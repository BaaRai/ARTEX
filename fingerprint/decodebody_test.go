package fingerprint

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// spyReadCloser is an io.ReadCloser that records whether Close ran.
type spyReadCloser struct {
	io.Reader
	closed bool
}

func (s *spyReadCloser) Close() error {
	s.closed = true
	return nil
}

// TestDecodeBodyZstdRegistersCloser is the regression for the bug where the
// zstd decoder was wrapped in a closerAdapter but never appended to the
// closers slice, so closing the response body never released the decoder's
// window buffers. It asserts the zstd layer is present among the closers and
// that closing the decoded body closes the source reader.
func TestDecodeBodyZstdRegistersCloser(t *testing.T) {
	payload := []byte(strings.Repeat("zstd window buffers must be released. ", 32))
	src := &spyReadCloser{Reader: bytes.NewReader(zstdBytes(payload))}

	decoded, err := decodeBody(src, "zstd")
	if err != nil {
		t.Fatalf("decodeBody: %v", err)
	}

	cr, ok := decoded.(*closingReader)
	if !ok {
		t.Fatalf("decodeBody returned %T, want *closingReader", decoded)
	}
	// A single "zstd" coding must yield two closers: the source plus the
	// zstd decoder adapter. Before the fix this was just one.
	if len(cr.closers) != 2 {
		t.Errorf("expected the zstd decoder to be registered as a closer (want 2 closers), got %d", len(cr.closers))
	}

	body, err := io.ReadAll(decoded)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(body, payload) {
		t.Errorf("decoded %d bytes, want %d", len(body), len(payload))
	}

	if err := decoded.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if !src.closed {
		t.Error("closing the decoded body did not close the source reader")
	}
}

// TestClosingReaderClosesEveryCloser checks closingReader.Close runs every
// registered closer, not just the first.
func TestClosingReaderClosesEveryCloser(t *testing.T) {
	a := &spyReadCloser{Reader: strings.NewReader("a")}
	b := &spyReadCloser{Reader: strings.NewReader("b")}
	cr := &closingReader{Reader: a, closers: []io.Closer{a, b}}

	if _, err := io.ReadAll(cr); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := cr.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if !a.closed || !b.closed {
		t.Errorf("expected both closers closed, got a=%v b=%v", a.closed, b.closed)
	}
}

// TestCloserAdapterDelegatesClose checks closerAdapter routes Close to its
// close func and tolerates a nil one.
func TestCloserAdapterDelegatesClose(t *testing.T) {
	called := false
	ca := closerAdapter{Reader: strings.NewReader("x"), close: func() { called = true }}
	if err := ca.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if !called {
		t.Error("closerAdapter.Close did not invoke the wrapped close func")
	}

	nilClose := closerAdapter{Reader: strings.NewReader("y")}
	if err := nilClose.Close(); err != nil {
		t.Errorf("nil close: %v", err)
	}
}
