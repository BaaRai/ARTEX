package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// A pipe frame is delimited by a NUL byte and nothing bounded its length, so a
// peer that never sends one grew the read buffer until the process ran out of
// memory. The websocket transport has had a 32 MiB read limit all along.
func TestPipeCDPRejectsOversizedFrame(t *testing.T) {
	huge := bytes.Repeat([]byte("a"), maxCDPFrameBytes+1)
	tr := newPipeCDPTransport(discardWriteCloser{}, io.NopCloser(bytes.NewReader(huge)))
	if _, err := tr.ReadMessage(); !errors.Is(err, errCDPFrameTooLarge) {
		t.Fatalf("ReadMessage of an unterminated %d byte frame = %v, want errCDPFrameTooLarge", len(huge), err)
	}
	// A frame at the limit is still a frame.
	atLimit := append(bytes.Repeat([]byte("a"), maxCDPFrameBytes), 0)
	tr = newPipeCDPTransport(discardWriteCloser{}, io.NopCloser(bytes.NewReader(atLimit)))
	raw, err := tr.ReadMessage()
	if err != nil || len(raw) != maxCDPFrameBytes {
		t.Fatalf("ReadMessage at the limit = %d bytes, %v; want %d bytes, nil", len(raw), err, maxCDPFrameBytes)
	}
}

func TestPipeCDPRejectsOversizedWrite(t *testing.T) {
	var out bytes.Buffer
	tr := newPipeCDPTransport(writeCloser{&out}, io.NopCloser(bytes.NewReader(nil)))
	if err := tr.WriteMessage(bytes.Repeat([]byte("a"), maxCDPFrameBytes+1)); !errors.Is(err, errCDPFrameTooLarge) {
		t.Fatalf("WriteMessage of an oversized frame = %v, want errCDPFrameTooLarge", err)
	}
}

type writeCloser struct{ w io.Writer }

type discardWriteCloser struct{}

func (discardWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriteCloser) Close() error                { return nil }

func (w writeCloser) Write(p []byte) (int, error) { return w.w.Write(p) }
func (w writeCloser) Close() error                { return nil }

// wedgedTransport accepts a write and never finishes it. Nothing bounded a
// write, and every caller behind writeMu waited on it, so one wedged write held
// the whole session.
type wedgedTransport struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newWedgedTransport() *wedgedTransport { return &wedgedTransport{closed: make(chan struct{})} }

func (t *wedgedTransport) ReadMessage() ([]byte, error) { <-t.closed; return nil, io.EOF }
func (t *wedgedTransport) WriteMessage([]byte) error    { <-t.closed; return io.EOF }
func (t *wedgedTransport) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

func TestCDPConnWriteTimeoutEndsTheLink(t *testing.T) {
	old := cdpWriteTimeout
	cdpWriteTimeout = 100 * time.Millisecond
	defer func() { cdpWriteTimeout = old }()

	conn := newCDPConn(newWedgedTransport(), nil)
	defer conn.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := conn.Call(context.Background(), "", "Browser.getVersion", nil)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if !errors.Is(err, errCDPWriteTimeout) {
			t.Fatalf("Call on a wedged link = %v, want errCDPWriteTimeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Call on a wedged link never returned")
	}
	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("the link stayed open after a write timed out")
	}
}

// idleTransport answers nothing and writes into a sink, so the read loop stays
// parked while events are broadcast.
type idleTransport struct {
	mu     sync.Mutex
	writes [][]byte
	closed chan struct{}
	once   sync.Once
}

func newIdleTransport() *idleTransport { return &idleTransport{closed: make(chan struct{})} }

func (t *idleTransport) ReadMessage() ([]byte, error) { <-t.closed; return nil, io.EOF }
func (t *idleTransport) WriteMessage(b []byte) error {
	t.mu.Lock()
	t.writes = append(t.writes, append([]byte(nil), b...))
	t.mu.Unlock()
	return nil
}
func (t *idleTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

// A subscriber that falls behind used to lose events silently, and a proxied CDP
// client waiting for one of them then waited forever. It loses the link instead.
func TestSubscribeRawEventsClosesWhenItFallsBehind(t *testing.T) {
	conn := newCDPConn(newIdleTransport(), nil)
	defer conn.Close()
	ch, unsub := conn.SubscribeRawEvents()
	defer unsub()

	event, _ := json.Marshal(map[string]any{"method": "Page.loadEventFired", "params": map[string]any{}})
	for i := 0; i < 512; i++ {
		conn.broadcastRawEvent(event)
	}
	// The channel is closed, and what it did deliver is readable.
	delivered := 0
	for range ch {
		delivered++
	}
	if delivered == 0 {
		t.Fatal("the subscription delivered nothing before it closed")
	}
	if delivered >= 512 {
		t.Fatalf("delivered %d of 512 events, want the subscription to close when it falls behind", delivered)
	}
}

// emptyFrameTransport hands the read loop empty frames forever, the shape a peer
// that only ever writes the NUL delimiter produces.
type emptyFrameTransport struct {
	mu     sync.Mutex
	reads  int
	closed chan struct{}
	once   sync.Once
}

func newEmptyFrameTransport() *emptyFrameTransport {
	return &emptyFrameTransport{closed: make(chan struct{})}
}

func (t *emptyFrameTransport) ReadMessage() ([]byte, error) {
	select {
	case <-t.closed:
		return nil, io.EOF
	default:
	}
	t.mu.Lock()
	t.reads++
	t.mu.Unlock()
	return nil, nil
}
func (t *emptyFrameTransport) WriteMessage([]byte) error { return nil }
func (t *emptyFrameTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

// An empty frame is not work: a peer that sends delimiters only kept the read
// loop at a full core.
func TestCDPConnEndsOnEmptyFrames(t *testing.T) {
	tr := newEmptyFrameTransport()
	conn := newCDPConn(tr, nil)
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the link stayed open on a stream of empty frames")
	}
	tr.mu.Lock()
	reads := tr.reads
	tr.mu.Unlock()
	if reads > 10*maxEmptyCDPFrames {
		t.Fatalf("read %d empty frames before ending the link, want at most %d", reads, maxEmptyCDPFrames)
	}
}

// A subscriber that arrives after the link ended used to wait forever for events
// that can never arrive.
func TestSubscribeRawEventsAfterCloseIsClosed(t *testing.T) {
	conn := newCDPConn(newIdleTransport(), nil)
	conn.Close()
	ch, unsub := conn.SubscribeRawEvents()
	defer unsub()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("a subscription on a closed link delivered an event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a subscription on a closed link never closed its channel")
	}
}

// countingTransport blocks every write until the test releases it, so a writer
// that starts while another is still inside the transport is visible as a count
// above one. Closing the transport deliberately does not release a blocked
// write: that is what a wedged link looks like, and releasing on Close would let
// the first write finish and hide a second one starting.
type countingTransport struct {
	mu      sync.Mutex
	starts  int
	inWrite int
	maxIn   int
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newCountingTransport() *countingTransport {
	return &countingTransport{release: make(chan struct{}), closed: make(chan struct{})}
}

func (t *countingTransport) ReadMessage() ([]byte, error) { <-t.closed; return nil, io.EOF }
func (t *countingTransport) WriteMessage([]byte) error {
	t.mu.Lock()
	t.starts++
	t.inWrite++
	if t.inWrite > t.maxIn {
		t.maxIn = t.inWrite
	}
	t.mu.Unlock()
	<-t.release
	t.mu.Lock()
	t.inWrite--
	t.mu.Unlock()
	return io.EOF
}
func (t *countingTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}
func (t *countingTransport) started() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.starts
}

// After a write times out, the goroutine that made it is still inside the
// transport. A caller queued behind it used to start a second write on the same
// link, which is a panic in the websocket writer rather than an error.
func TestCDPConnQueuedWriteAfterTimeoutDoesNotStart(t *testing.T) {
	old := cdpWriteTimeout
	cdpWriteTimeout = 100 * time.Millisecond
	defer func() { cdpWriteTimeout = old }()

	tr := newCountingTransport()
	conn := newCDPConn(tr, nil)
	defer conn.Close()
	defer close(tr.release)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = conn.Call(context.Background(), "", "Browser.getVersion", nil)
		}()
	}
	wg.Wait()
	tr.mu.Lock()
	maxIn := tr.maxIn
	tr.mu.Unlock()
	if maxIn > 1 {
		t.Fatalf("%d writes were in flight at once, want 1: a queued writer started on a wedged link", maxIn)
	}
	if starts := tr.started(); starts != 1 {
		t.Fatalf("%d writes were started, want 1: the link was closed before the queued calls reached the transport", starts)
	}
}

// A deadline only bounds a write if it reaches the transport a browser session
// actually uses. wsCDPTransport is that transport, and it did not implement
// SetWriteDeadline, so the deadline write() set was dropped for every real
// session and only the timer behind it bounded a wedged write.
var _ cdpDeadlineSetter = (*wsCDPTransport)(nil)

// deadlineRecorder records the deadlines a write sets and clears. Its read side
// blocks until the link is closed, so the connection is still open when the test
// writes to it: a reader that returns at once shuts the link down first.
type deadlineRecorder struct {
	mu        sync.Mutex
	deadlines []time.Time
	writes    int
	closed    chan struct{}
	closeOnce sync.Once
}

func newDeadlineRecorder() *deadlineRecorder {
	return &deadlineRecorder{closed: make(chan struct{})}
}

func (t *deadlineRecorder) ReadMessage() ([]byte, error) {
	<-t.closed
	return nil, io.EOF
}
func (t *deadlineRecorder) WriteMessage([]byte) error {
	t.mu.Lock()
	t.writes++
	t.mu.Unlock()
	return nil
}
func (t *deadlineRecorder) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}
func (t *deadlineRecorder) SetWriteDeadline(d time.Time) error {
	t.mu.Lock()
	t.deadlines = append(t.deadlines, d)
	t.mu.Unlock()
	return nil
}

func TestCDPConnSetsTheWriteDeadlineOnItsTransport(t *testing.T) {
	tr := newDeadlineRecorder()
	conn := newCDPConn(tr, nil)
	defer conn.Close()
	conn.Send("", "Browser.getVersion", nil)

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.writes != 1 {
		t.Fatalf("transport saw %d writes, want 1", tr.writes)
	}
	if len(tr.deadlines) < 2 {
		t.Fatalf("transport saw %d deadline calls, want a bound and a clear", len(tr.deadlines))
	}
	if tr.deadlines[0].IsZero() {
		t.Error("the write was sent without a deadline")
	}
	if !tr.deadlines[len(tr.deadlines)-1].IsZero() {
		t.Error("the deadline was not cleared after the write")
	}
}

// A frame that reaches the budget and then continues without a delimiter used
// to be diagnosed only after another buffered read: ReadSlice waits for a full
// buffer or the delimiter, so the single byte past the budget sat in a partial
// buffer until 64 KiB more arrived. The byte after the budget is checked
// directly now, so the oversize frame is reported as soon as it overshoots.
func TestPipeCDPRejectsFramePastTheBudgetWithoutAnotherRead(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	tr := newPipeCDPTransport(discardWriteCloser{}, pr)

	release := make(chan struct{})
	go func() {
		defer close(release)
		chunk := bytes.Repeat([]byte("a"), 32<<10)
		for written := 0; written < maxCDPFrameBytes; written += len(chunk) {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		// One byte past the budget and no delimiter: the read has everything it
		// needs to reject the frame, and nothing more will arrive.
		if _, err := pw.Write([]byte("b")); err != nil {
			return
		}
		<-release
	}()

	done := make(chan error, 1)
	go func() {
		_, err := tr.ReadMessage()
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, errCDPFrameTooLarge) {
			t.Fatalf("ReadMessage of a frame one byte past the budget = %v, want errCDPFrameTooLarge", err)
		}
	case <-time.After(5 * time.Second):
		pw.Close()
		t.Fatal("ReadMessage waited for another buffered read before reporting the oversize frame")
	}
	pw.Close()
}
