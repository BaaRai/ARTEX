package torctl

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeControl runs a minimal tor control port: cookie auth, one NEWNYM reply
// and an optional BOOTSTRAP 100% event. It returns the listen address and a
// counter of NEWNYM commands seen.
func fakeControl(t *testing.T, cookie, newnymReply string, bootstrap bool) (addr string, newnyms *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				if !strings.HasPrefix(strings.TrimSpace(line), "AUTHENTICATE ") {
					c.Write([]byte("510 Invalid or bad cookie\r\n"))
					return
				}
				got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "AUTHENTICATE "))
				// The control protocol carries the cookie hex-encoded.
				if got != hex.EncodeToString([]byte(cookie)) {
					c.Write([]byte("510 Invalid or bad cookie\r\n"))
					return
				}
				c.Write([]byte("250 OK\r\n"))
				line, _ = r.ReadString('\n')
				if strings.TrimSpace(line) != "SIGNAL NEWNYM" {
					return
				}
				atomic.AddInt32(&n, 1)
				c.Write([]byte(newnymReply + "\r\n"))
				if bootstrap {
					c.Write([]byte("+BOOTSTRAP PROGRESS=100 TAG=done\r\n"))
				}
				io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	return ln.Addr().String(), &n
}

// writeCookie writes a cookie file and returns its path. Tor writes the cookie
// as raw bytes with no trailing newline, so the test does the same — the
// Rotator must hex-encode exactly the file's bytes.
func writeCookie(t *testing.T, cookie string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "control.authcookie")
	if err := os.WriteFile(p, []byte(cookie), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRotateSuccess(t *testing.T) {
	addr, newnyms := fakeControl(t, "deadbeef", "250 OK", true)
	r := &Rotator{CookiePath: writeCookie(t, "deadbeef"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	if err := r.Rotate(context.Background(), addr); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if got := atomic.LoadInt32(newnyms); got != 1 {
		t.Fatalf("NEWNYM count = %d, want 1", got)
	}
}

func TestRotateBadCookie(t *testing.T) {
	addr, _ := fakeControl(t, "expected", "250 OK", true)
	r := &Rotator{CookiePath: writeCookie(t, "wrong"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	err := r.Rotate(context.Background(), addr)
	if err == nil || !strings.Contains(err.Error(), "auth") {
		t.Fatalf("err = %v, want auth failure", err)
	}
}

func TestRotateMissingCookieFile(t *testing.T) {
	addr, _ := fakeControl(t, "x", "250 OK", true)
	r := &Rotator{CookiePath: filepath.Join(t.TempDir(), "nope"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	if err := r.Rotate(context.Background(), addr); err == nil {
		t.Fatal("want error for missing cookie file")
	}
}

func TestRotateNewnymRejected(t *testing.T) {
	addr, _ := fakeControl(t, "c", "552 ControlPort not enabled", true)
	r := &Rotator{CookiePath: writeCookie(t, "c"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	err := r.Rotate(context.Background(), addr)
	if err == nil || !strings.Contains(err.Error(), "552") {
		t.Fatalf("err = %v, want the 552 reply", err)
	}
}

func TestRotateNoBootstrapStillSucceeds(t *testing.T) {
	// 250 on NEWNYM is the guarantee; the bootstrap wait is best-effort, so a
	// silent control port still rotates — just no later than bootstrapGrace.
	addr, _ := fakeControl(t, "c", "250 OK", false)
	r := &Rotator{CookiePath: writeCookie(t, "c"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	start := time.Now()
	if err := r.Rotate(context.Background(), addr); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if d := time.Since(start); d > bootstrapGrace+2*time.Second {
		t.Fatalf("Rotate took %v, want <= bootstrapGrace+2s", d)
	}
}

func TestRotateRateLimited(t *testing.T) {
	addr, newnyms := fakeControl(t, "c", "250 OK", true)
	r := &Rotator{CookiePath: writeCookie(t, "c"), MinInterval: 150 * time.Millisecond, Timeout: 5 * time.Second}
	if err := r.Rotate(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := r.Rotate(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("second Rotate took %v, want >= MinInterval", d)
	}
	if got := atomic.LoadInt32(newnyms); got != 2 {
		t.Fatalf("NEWNYM count = %d, want 2", got)
	}
}

func TestRotateContextCancel(t *testing.T) {
	addr, _ := fakeControl(t, "c", "250 OK", true)
	r := &Rotator{CookiePath: writeCookie(t, "c"), MinInterval: time.Millisecond, Timeout: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Rotate(ctx, addr); err == nil {
		t.Fatal("want error from cancelled context")
	}
}

func TestRotateDialFailure(t *testing.T) {
	r := &Rotator{CookiePath: writeCookie(t, "c"), MinInterval: time.Millisecond, Timeout: 2 * time.Second}
	// Port 1 on loopback: nothing listens there.
	if err := r.Rotate(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("want dial error")
	}
}

// fakeControlInfo runs a control port that answers cookie auth plus one
// GETINFO status/bootstrap-phase with the given reply line.
func fakeControlInfo(t *testing.T, cookie, phaseReply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				if !strings.HasPrefix(strings.TrimSpace(line), "AUTHENTICATE ") {
					c.Write([]byte("514 Authentication required.\r\n"))
					return
				}
				got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "AUTHENTICATE "))
				if got != hex.EncodeToString([]byte(cookie)) {
					c.Write([]byte("515 Authentication failed: Wrong length on authentication cookie.\r\n"))
					return
				}
				c.Write([]byte("250 OK\r\n"))
				r.ReadString('\n') // GETINFO status/bootstrap-phase
				c.Write([]byte(phaseReply + "\r\n"))
				io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestBootstrapCompleteAt100(t *testing.T) {
	// The exact reply line dperson/torproxy's tor sends once bootstrapped.
	addr := fakeControlInfo(t, "c", `250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`)
	ok, err := (&Rotator{CookiePath: writeCookie(t, "c")}).BootstrapComplete(context.Background(), addr)
	if err != nil {
		t.Fatalf("BootstrapComplete: %v", err)
	}
	if !ok {
		t.Fatal("want bootstrap complete")
	}
}

func TestBootstrapCompletePartial(t *testing.T) {
	addr := fakeControlInfo(t, "c", "250-status/bootstrap-phase=BOOTSTRAP PHASE DIRECTORY; PROGRESS=62; SUMMARY=Fetching server descriptors")
	ok, err := (&Rotator{CookiePath: writeCookie(t, "c")}).BootstrapComplete(context.Background(), addr)
	if err != nil {
		t.Fatalf("BootstrapComplete: %v", err)
	}
	if ok {
		t.Fatal("want not complete at PROGRESS=62")
	}
}

func TestBootstrapCompleteBadCookie(t *testing.T) {
	addr := fakeControlInfo(t, "expected", "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"")
	_, err := (&Rotator{CookiePath: writeCookie(t, "wrong")}).BootstrapComplete(context.Background(), addr)
	if err == nil {
		t.Fatal("want auth error")
	}
}

func TestBootstrapCompleteMissingCookieFile(t *testing.T) {
	addr := fakeControlInfo(t, "c", "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"")
	_, err := (&Rotator{CookiePath: filepath.Join(t.TempDir(), "nope")}).BootstrapComplete(context.Background(), addr)
	if err == nil {
		t.Fatal("want error for missing cookie file")
	}
}

func TestBootstrapCompleteDialFailure(t *testing.T) {
	_, err := (&Rotator{CookiePath: writeCookie(t, "c")}).BootstrapComplete(context.Background(), "127.0.0.1:1")
	if err == nil {
		t.Fatal("want dial error")
	}
}

func TestBootstrapProgressParsing(t *testing.T) {
	cases := []struct {
		in     string
		wantN  int
		wantOK bool
	}{
		{`250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`, 100, true},
		{"250-status/bootstrap-phase=BOOTSTRAP PHASE FINAL; PROGRESS=100; SUMMARY=Done", 100, true},
		{"250-status/bootstrap-phase=BOOTSTRAP PHASE DIRECTORY; PROGRESS=62; SUMMARY=...", 62, true},
		{"250-status/bootstrap-phase=...", 0, false},
		{"511 Unrecognized command", 0, false},
	}
	for _, c := range cases {
		n, ok := bootstrapProgress(c.in)
		if n != c.wantN || ok != c.wantOK {
			t.Errorf("bootstrapProgress(%q) = %d,%v; want %d,%v", c.in, n, ok, c.wantN, c.wantOK)
		}
	}
}

func TestHookNoopWithoutRegistration(t *testing.T) {
	SetHook(nil)
	if err := Hook(context.Background()); err != nil {
		t.Fatalf("Hook: %v", err)
	}
}

func TestRoundTripperRunsHook(t *testing.T) {
	var called int32
	SetHook(func(ctx context.Context) error {
		atomic.AddInt32(&called, 1)
		return nil
	})
	defer SetHook(nil)
	rt := RoundTripper(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}))
	resp, err := rt.RoundTrip(httptest.NewRequest("GET", "https://example.com/", nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := atomic.LoadInt32(&called); got != 1 {
		t.Fatalf("hook calls = %d, want 1", got)
	}
}

func TestRoundTripperHookErrorNotFatal(t *testing.T) {
	SetHook(func(ctx context.Context) error { return errors.New("control port down") })
	defer SetHook(nil)
	rt := RoundTripper(roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}))
	if _, err := rt.RoundTrip(httptest.NewRequest("GET", "https://example.com/", nil)); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
