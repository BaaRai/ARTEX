package torctl

import (
	"context"
	"log"
	"net/http"
	"sync"
)

var (
	hookMu sync.RWMutex
	hook   func(ctx context.Context) error
)

// SetHook registers the function every WebFetch / HTTP tool call runs before
// dialing. The server registers it once at startup; the hook itself decides
// (from the rotate_ip setting and the global proxy) whether a rotation is due.
// SetHook(nil) removes the hook.
func SetHook(fn func(ctx context.Context) error) {
	hookMu.Lock()
	defer hookMu.Unlock()
	hook = fn
}

// Hook runs the registered rotation function, if any. It is a no-op until
// SetHook is called, so transports built outside the server (tests, CLI tools)
// keep working unchanged.
func Hook(ctx context.Context) error {
	hookMu.RLock()
	fn := hook
	hookMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx)
}

// RoundTripper wraps an http.RoundTripper so every request first asks tor for
// a fresh circuit. A rotation failure is logged and never fatal: the request
// proceeds on whatever circuit tor already has.
func RoundTripper(inner http.RoundTripper) http.RoundTripper {
	return &rotateRoundTripper{inner: inner}
}

type rotateRoundTripper struct{ inner http.RoundTripper }

func (t *rotateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := Hook(req.Context()); err != nil {
		log.Printf("[tor] circuit rotation failed: %v", err)
	}
	return t.inner.RoundTrip(req)
}
