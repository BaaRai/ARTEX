package server

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// gorillaDeadlineTransport reads its deadline field without synchronization,
// the way gorilla's frame writer reads Conn.writeDeadline, and stays inside
// WriteMessage until the test lets it go.
type gorillaDeadlineTransport struct {
	deadline time.Time // unsynchronized on purpose
	release  chan struct{}
}

func (t *gorillaDeadlineTransport) ReadMessage() ([]byte, error) {
	<-t.release
	return nil, io.EOF
}

func (t *gorillaDeadlineTransport) WriteMessage([]byte) error {
	_ = t.deadline
	<-t.release
	_ = t.deadline
	return nil
}

func (t *gorillaDeadlineTransport) Close() error                       { return nil }
func (t *gorillaDeadlineTransport) SetWriteDeadline(d time.Time) error { t.deadline = d; return nil }

// A write that timed out leaves its writer inside the transport. Clearing the
// deadline then would write the field the writer reads, with nothing ordering
// the two, so the deadline stays until a write actually returns.
func TestCDPWriteLeavesTheDeadlineAloneWhileItsWriterRuns(t *testing.T) {
	old := cdpWriteTimeout
	cdpWriteTimeout = 20 * time.Millisecond
	defer func() { cdpWriteTimeout = old }()

	tr := &gorillaDeadlineTransport{release: make(chan struct{})}
	conn := newCDPConn(tr, nil)
	errc := make(chan error, 1)
	go func() { errc <- conn.write([]byte(`{}`)) }()
	select {
	case err := <-errc:
		if !errors.Is(err, errCDPWriteTimeout) {
			t.Fatalf("write = %v, want errCDPWriteTimeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write was not bounded by its timeout")
	}
	close(tr.release)
}

type errorTransport struct {
	err    error
	closed chan struct{}
	once   sync.Once
}

func newErrorTransport(err error) *errorTransport {
	return &errorTransport{err: err, closed: make(chan struct{})}
}

func (t *errorTransport) ReadMessage() ([]byte, error) {
	<-t.closed
	return nil, io.EOF
}

func (t *errorTransport) WriteMessage([]byte) error { return t.err }

func (t *errorTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

// A transport keeps its write error, so the link it belongs to is over. Left
// open, Done stays open and Ensure hands the dead connection out again.
func TestCDPWriteErrorEndsTheLink(t *testing.T) {
	conn := newCDPConn(newErrorTransport(errors.New("broken pipe")), nil)
	if err := conn.write([]byte(`{}`)); err == nil {
		t.Fatal("a transport write error was dropped")
	}
	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the link stayed open after a transport write error")
	}
}

// A write the transport itself timed out reads as this package's timeout, so a
// caller can tell a wedged link from a broken one.
func TestCDPTransportTimeoutIsReportedAsATimeout(t *testing.T) {
	tr := newErrorTransport(&net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded})
	conn := newCDPConn(tr, nil)
	if err := conn.write([]byte(`{}`)); !errors.Is(err, errCDPWriteTimeout) {
		t.Fatalf("write = %v, want errCDPWriteTimeout", err)
	}
}

// A frame the transport refuses to write never reached the link, so it must not
// end it.
func TestCDPRefusedFrameDoesNotEndTheLink(t *testing.T) {
	conn := newCDPConn(newErrorTransport(errCDPFrameTooLarge), nil)
	defer conn.Close()
	if err := conn.write([]byte(`{}`)); !errors.Is(err, errCDPFrameTooLarge) {
		t.Fatalf("write = %v, want errCDPFrameTooLarge", err)
	}
	select {
	case <-conn.Done():
		t.Fatal("a frame the transport refused ended the link")
	default:
	}
}
