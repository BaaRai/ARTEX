package ratecap

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MutationCap is an enforced per-run pause for loops of state-changing requests.
// It counts the state-changing verbs (POST, PUT, PATCH, DELETE) to one endpoint
// in a sliding window; once more than Max fall in Window, that endpoint is held
// for Pause and its state-changing requests are refused. GET and the other safe
// verbs are never counted or held. The zero MutationCap is off.
//
// An endpoint is (host, method, path template): the path is collapsed so that
// /users/1 and /users/2 are one endpoint, and a loop cannot slip the cap by
// walking ids.
type MutationCap struct {
	Window time.Duration // the sliding window the count is taken over
	Max    int           // the most state-changing requests to one endpoint in Window before the pause
	Pause  time.Duration // how long the endpoint is held once the count is passed
}

// off reports whether the cap counts nothing.
func (c MutationCap) off() bool { return c.Max <= 0 && c.Window <= 0 && c.Pause <= 0 }

// Off reports whether the cap holds nothing, so callers keep the default path.
func (c MutationCap) Off() bool { return c.off() }

// Validate refuses a half-set cap, so a bad value is an error rather than a
// silent off. The zero cap is off and valid; a configured cap needs a positive
// Max, Window and Pause, and no negative value.
func (c MutationCap) Validate() error {
	// A negative value is never off: check it before the off() early-return, so
	// a value like {window:-1, pause:-1} is an error rather than a silent off.
	if c.Window < 0 || c.Pause < 0 || c.Max < 0 {
		return fmt.Errorf("mutation cap has a negative value (window %s, max %d, pause %s)", c.Window, c.Max, c.Pause)
	}
	if c.off() {
		return nil
	}
	if c.Max <= 0 {
		return fmt.Errorf("mutation cap Window is %s but Max is %d: a window with no count holds nothing", c.Window, c.Max)
	}
	if c.Window <= 0 {
		return fmt.Errorf("mutation cap Max is %d but Window is %s: a count with no window never fills", c.Max, c.Window)
	}
	if c.Pause <= 0 {
		return fmt.Errorf("mutation cap Max is %d but Pause is %s: a cap that holds for no time is not a pause", c.Max, c.Pause)
	}
	return nil
}

// LooserThan reports whether c holds less than base: a higher count before the
// pause, a shorter pause, or a shorter window (fewer requests seen together). A
// run keeps its mutation cap the way it keeps its rate cap, and turning it off
// is the loosest of all.
func (c MutationCap) LooserThan(base MutationCap) bool {
	if base.off() {
		return false
	}
	if c.off() {
		return true
	}
	return c.Max > base.Max || c.Pause < base.Pause || c.Window < base.Window
}

// Fingerprint is a stable short string identifying the cap, for the proxy
// recreation fingerprint.
func (c MutationCap) Fingerprint() string {
	return fmt.Sprintf("%d/%s/%s", c.Max, c.Window, c.Pause)
}

// mutatingMethods are the verbs the cap counts. A safe or idempotent-read verb
// is never counted or held.
var mutatingMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// IsMutating reports whether method is a state-changing verb the cap counts.
func IsMutating(method string) bool {
	return mutatingMethods[strings.ToUpper(strings.TrimSpace(method))]
}

var (
	reNumeric = regexp.MustCompile(`^\d+$`)
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reLong    = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	reDigit   = regexp.MustCompile(`[0-9]`)
)

// TemplatePath collapses high-cardinality path segments into placeholders, so a
// loop over /users/1, /users/2 is one endpoint. It matches db.TemplatePath; it
// is reproduced here to keep this package a leaf with no ARTEX dependency, so
// both proxies key an endpoint the same way.
func TemplatePath(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		switch {
		case s == "":
			continue
		case reNumeric.MatchString(s):
			segs[i] = "{id}"
		case reUUID.MatchString(s):
			segs[i] = "{uuid}"
		case reHex.MatchString(s):
			segs[i] = "{hex}"
		case reLong.MatchString(s) && reDigit.MatchString(s):
			segs[i] = "{token}"
		}
	}
	return strings.Join(segs, "/")
}

// EndpointKey is the key the mutation cap counts against: host, method and the
// collapsed path. host is lowercased; method is upper.
func EndpointKey(host, method, path string) string {
	return strings.ToLower(strings.TrimSuffix(host, ".")) + "\x00" +
		strings.ToUpper(strings.TrimSpace(method)) + "\x00" + TemplatePath(path)
}

// mutationGuardKeysMax bounds the endpoints one run keeps state for.
const mutationGuardKeysMax = 8192

// MutationGuard enforces a MutationCap for one run. One guard belongs to one
// run. It is safe for concurrent use.
type MutationGuard struct {
	cap MutationCap
	now func() time.Time

	mu   sync.Mutex
	keys map[string]*mutState
}

type mutState struct {
	events      []time.Time // state-changing hits still inside the window
	pausedUntil time.Time   // the endpoint is held until here
}

// NewMutationGuard builds a guard for c. now is the clock, nil for time.Now.
func NewMutationGuard(c MutationCap, now func() time.Time) *MutationGuard {
	if now == nil {
		now = time.Now
	}
	return &MutationGuard{cap: c, now: now, keys: map[string]*mutState{}}
}

// Off reports whether the guard holds nothing.
func (g *MutationGuard) Off() bool { return g == nil || g.cap.off() }

// Cap returns the cap the guard enforces.
func (g *MutationGuard) Cap() MutationCap {
	if g == nil {
		return MutationCap{}
	}
	return g.cap
}

// Check reports whether a request to (host, method, path) may go. A safe verb,
// an off guard, or a nil guard always may. A state-changing verb may until more
// than Max of them fall in Window on its endpoint; then the endpoint is held and
// Check refuses it and every later one until Pause has passed, with retryAfter
// set to the time left on the hold. A refused request is not counted, so the
// pause does not stretch itself.
func (g *MutationGuard) Check(host, method, path string) (retryAfter time.Duration, allowed bool) {
	if g == nil || g.cap.off() || !IsMutating(method) {
		return 0, true
	}
	key := EndpointKey(host, method, path)
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	st := g.keys[key]
	if st == nil {
		if len(g.keys) >= mutationGuardKeysMax {
			g.pruneLocked(now)
		}
		st = &mutState{}
		g.keys[key] = st
	}
	if now.Before(st.pausedUntil) {
		return st.pausedUntil.Sub(now), false
	}
	// Drop hits that have aged out of the window.
	cutoff := now.Add(-g.cap.Window)
	kept := st.events[:0]
	for _, t := range st.events {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.events = kept
	if len(st.events) >= g.cap.Max {
		// The window is full: begin the pause and refuse this one.
		st.pausedUntil = now.Add(g.cap.Pause)
		st.events = st.events[:0]
		return g.cap.Pause, false
	}
	st.events = append(st.events, now)
	return 0, true
}

// pruneLocked makes room for one more endpoint. It drops every endpoint with no
// live hits and no running pause. If none is droppable (every endpoint is
// active or paused), it still drops one, the least recently seen, so the map is
// always bounded. It counts without mutating the endpoints it keeps. g.mu held.
func (g *MutationGuard) pruneLocked(now time.Time) {
	cutoff := now.Add(-g.cap.Window)
	freed := false
	var lruKey string
	var lruSeen time.Time
	have := false
	for key, st := range g.keys {
		live := 0
		var last time.Time
		for _, t := range st.events {
			if t.After(cutoff) {
				live++
			}
			if t.After(last) {
				last = t
			}
		}
		paused := now.Before(st.pausedUntil)
		if live == 0 && !paused {
			delete(g.keys, key)
			freed = true
			continue
		}
		// Only a non-paused endpoint may be force-dropped. Dropping one whose
		// pause is still running would discard the pause: the next request
		// rebuilds empty state and reaches the target, slipping the cap under
		// map pressure. A paused endpoint is kept even past the bound.
		if paused {
			continue
		}
		if !have || last.Before(lruSeen) {
			lruKey, lruSeen, have = key, last, true
		}
	}
	if !freed && have {
		delete(g.keys, lruKey)
	}
	// If every kept endpoint is actively paused, nothing is force-dropped and
	// the map is left over its bound; paused entries expire and prune later.
}
