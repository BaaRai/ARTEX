// Package ratecap is an enforced per-run rate cap for ARTEX's egress and
// recording proxies. It is deliberately a leaf with no ARTEX dependencies, so
// both the sandbox egress proxy and the traffic recording proxy can hold one
// without an import cycle. A caller passes an opaque host key string; this
// package does not parse URLs.
package ratecap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"
)

// RateCap is an enforced rate cap for one task run. Unlike a best-effort pacer
// that sends a request unpaced once its wait grows too long, a RateCap is set
// per run from outside the agent and never lets a request through over the cap:
// a request that cannot take a token within MaxWait is refused.
//
// Two token buckets gate each request: one for the whole run (RunRPS, RunBurst)
// and one per target host (HostRPS, HostBurst). A request takes a token from
// each active bucket. Either bucket is off on its own when its RPS is zero or
// less; the whole cap is off when all are, and then Acquire and Reserve allow
// every request at once and count nothing.
//
// A third, run-wide bucket gates opening a connection rather than sending a
// request (ConnRPS, ConnBurst). It exists so a port scan, which opens many
// connections but sends no request, is paced by the connection rate while a
// request inside a connection is still held to the request rate. Opening a
// connection takes one connection token (ConnAcquire); sending the first byte
// on it takes one request token (Acquire). The egress proxy uses this split for
// SOCKS5 only: when the connection bucket is off, opening a SOCKS5 connection
// takes a request token, as before.
type RateCap struct {
	RunRPS    float64       // run-wide refill, requests per second; <= 0 turns the run-wide bucket off
	RunBurst  float64       // run-wide bucket size, the most that may go at once
	HostRPS   float64       // per-host refill, requests per second; <= 0 turns the per-host bucket off
	HostBurst float64       // per-host bucket size
	ConnRPS   float64       // run-wide connection-open refill, connections per second; <= 0 turns the connection bucket off
	ConnBurst float64       // run-wide connection bucket size
	MaxWait   time.Duration // the longest a request waits for a token before it is refused; 0 refuses unless a token is free now
}

// off reports whether no bucket constrains anything. Off is every rate and
// burst at or below zero; a negative value does not count as off, it is refused
// by Validate.
func (c RateCap) off() bool {
	return c.RunRPS <= 0 && c.RunBurst <= 0 && c.HostRPS <= 0 && c.HostBurst <= 0 &&
		c.ConnRPS <= 0 && c.ConnBurst <= 0
}

// Off reports whether the cap constrains nothing, so callers can keep the
// default path byte for byte unchanged. Off means every value is unset or zero;
// a cap that Validate would refuse is not off.
func (c RateCap) Off() bool { return c.off() && c.MaxWait <= 0 }

// Validate refuses a cap that is neither off nor fully formed, so a bad value is
// an error rather than a silent off. A negative rate or burst, a burst without
// its rate, a rate without a burst that can admit a request, a non-finite
// number, a negative wait, and a wait set with no bucket are all errors. The
// zero RateCap (every value unset) is off and valid.
func (c RateCap) Validate() error {
	for _, f := range []struct {
		name string
		v    float64
	}{{"RunRPS", c.RunRPS}, {"RunBurst", c.RunBurst}, {"HostRPS", c.HostRPS}, {"HostBurst", c.HostBurst}, {"ConnRPS", c.ConnRPS}, {"ConnBurst", c.ConnBurst}} {
		if math.IsNaN(f.v) || math.IsInf(f.v, 0) {
			return fmt.Errorf("rate cap %s is not a finite number", f.name)
		}
		if f.v < 0 {
			return fmt.Errorf("rate cap %s is negative (%g); off is zero, not a negative number", f.name, f.v)
		}
	}
	if c.MaxWait < 0 {
		return fmt.Errorf("rate cap MaxWait is negative (%s)", c.MaxWait)
	}
	if err := validateBucket("Run", c.RunRPS, c.RunBurst); err != nil {
		return err
	}
	if err := validateBucket("Host", c.HostRPS, c.HostBurst); err != nil {
		return err
	}
	if err := validateBucket("Conn", c.ConnRPS, c.ConnBurst); err != nil {
		return err
	}
	if c.MaxWait > 0 && c.off() {
		return fmt.Errorf("rate cap MaxWait is %s but no bucket is set: a wait with no cap limits nothing", c.MaxWait)
	}
	return nil
}

// validateBucket refuses a half-set bucket: a rate without a burst that can
// admit a request, or a burst without a rate to refill it. Both values at zero
// is the bucket being off, which is allowed. Negatives are refused before this.
func validateBucket(name string, rps, burst float64) error {
	switch {
	case rps > 0 && burst < 1:
		return fmt.Errorf("rate cap %sRPS is %g but %sBurst is %g: a burst below 1 can never admit a request", name, rps, name, burst)
	case burst > 0 && rps == 0:
		return fmt.Errorf("rate cap %sBurst is %g but %sRPS is 0: a burst with no rate never refills", name, burst, name)
	}
	return nil
}

// ErrRateLimited is returned by Acquire when a request is refused because the
// run or host bucket would make it wait longer than MaxWait.
var ErrRateLimited = errors.New("ratecap: run rate cap exceeded")

// LooserThan reports whether c admits more than base on any axis: a higher rate
// or burst, a longer wait, or a bucket that base limited and c leaves off. It is
// how a run keeps its cap: a later request may hold or tighten the cap, never
// loosen or drop it. An off bucket (rate at or below zero) is the loosest, so
// turning a limited bucket off counts as loosening.
func (c RateCap) LooserThan(base RateCap) bool {
	return bucketLooser(c.RunRPS, c.RunBurst, base.RunRPS, base.RunBurst) ||
		bucketLooser(c.HostRPS, c.HostBurst, base.HostRPS, base.HostBurst) ||
		c.connLooser(base) ||
		c.MaxWait > base.MaxWait
}

// bucketLooser reports whether the bucket (rps, burst) admits more than
// (baseRPS, baseBurst). Off (rps at or below zero) is unlimited, so it is looser
// than any set bucket; setting a bucket that was off is tighter, never looser.
func bucketLooser(rps, burst, baseRPS, baseBurst float64) bool {
	off := rps <= 0
	baseOff := baseRPS <= 0
	if off {
		return !baseOff
	}
	if baseOff {
		return false
	}
	return rps > baseRPS || burst > baseBurst
}

// connLooser reports whether c's connection gating admits more SOCKS5 opens than
// base's. The connection bucket does not act alone: when it is off a SOCKS5 open
// takes a request token (run and host, see sandbox/proxy.go), so an off
// connection bucket backed by a run or host request bucket still paces opens.
// Setting a connection bucket then stops opens taking a request token and paces
// them by the connection rate instead, which is looser when base was pacing
// opens through its request buckets. So, unlike a plain per-axis compare:
//   - c sets a connection bucket, base has none: looser iff base had a run or
//     host request bucket pacing opens; base fully off left opens unlimited, so
//     setting a bucket is a tightening.
//   - c has no connection bucket, base has one: dropping it is looser (the open
//     stops being connection-paced), as an off bucket is looser on any axis.
//   - both set: the usual rate/burst compare.
func (c RateCap) connLooser(base RateCap) bool {
	cOff := c.ConnRPS <= 0
	baseOff := base.ConnRPS <= 0
	switch {
	case cOff && baseOff:
		return false
	case cOff:
		return true
	case baseOff:
		return base.RunRPS > 0 || base.HostRPS > 0 || base.RunBurst > 0 || base.HostBurst > 0
	default:
		return c.ConnRPS > base.ConnRPS || c.ConnBurst > base.ConnBurst
	}
}

// Fingerprint is a stable short string identifying the cap, for the proxy
// recreation fingerprint: a run whose cap changes gets a new proxy that reads
// the new cap from its environment.
func (c RateCap) Fingerprint() string {
	g := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	return g(c.RunRPS) + "/" + g(c.RunBurst) + "/" + g(c.HostRPS) + "/" + g(c.HostBurst) + "/" +
		g(c.ConnRPS) + "/" + g(c.ConnBurst) + "/" + c.MaxWait.String()
}

// runLimiterHostsMax bounds the per-host buckets one run keeps. A scan of many
// hosts would otherwise keep a bucket for each for the life of the run. The
// bound is generous: a single run rarely touches this many hosts.
const runLimiterHostsMax = 4096

// RunLimiter enforces a RateCap for one run. One RunLimiter belongs to one run:
// the egress proxy of a task holds its own, and the recording proxy holds one
// per task, so two runs never share a bucket. It is safe for concurrent use.
type RunLimiter struct {
	cap RateCap
	now func() time.Time // injected clock; nil uses time.Now

	mu    sync.Mutex
	run   *tokenBucket // nil when the run-wide bucket is off
	conn  *tokenBucket // nil when the connection bucket is off; run-wide, gates opening a connection
	hosts map[string]*tokenBucket
}

// tokenBucket is a classic token bucket. Reservations may drive tokens below
// zero: the deficit is how many token-times a waiting request must still wait,
// which keeps concurrent waiters in order.
type tokenBucket struct {
	rps    float64
	burst  float64
	tokens float64
	last   time.Time
}

// NewRunLimiter builds a limiter for c. now is the clock, nil for time.Now;
// tests inject their own. An off cap still yields a usable limiter whose Acquire
// and Reserve are no-ops, so callers need not special-case it.
func NewRunLimiter(c RateCap, now func() time.Time) *RunLimiter {
	if now == nil {
		now = time.Now
	}
	l := &RunLimiter{cap: c, now: now, hosts: map[string]*tokenBucket{}}
	if c.RunRPS > 0 {
		l.run = &tokenBucket{rps: c.RunRPS, burst: c.RunBurst, tokens: c.RunBurst, last: now()}
	}
	if c.ConnRPS > 0 {
		l.conn = &tokenBucket{rps: c.ConnRPS, burst: c.ConnBurst, tokens: c.ConnBurst, last: now()}
	}
	return l
}

// HasConnRate reports whether the connection bucket is set, so the egress proxy
// knows to split SOCKS5 into a connection token on open and a request token on
// the first byte, rather than a request token on open.
func (l *RunLimiter) HasConnRate() bool { return l != nil && l.conn != nil }

// Cap returns the cap the limiter enforces.
func (l *RunLimiter) Cap() RateCap {
	if l == nil {
		return RateCap{}
	}
	return l.cap
}

// Off reports whether the limiter constrains nothing.
func (l *RunLimiter) Off() bool { return l == nil || l.cap.off() }

// hostBucket returns the per-host bucket for key, making it on first use. A new
// bucket starts full at now, the same instant Reserve read for its reserve call,
// so the first reserve sees zero elapsed rather than a negative interval (which
// would charge a spurious sub-token wait and refuse the first request under a
// zero MaxWait). It returns nil when the per-host bucket is off. l.mu is held.
func (l *RunLimiter) hostBucket(key string, now time.Time) *tokenBucket {
	if l.cap.HostRPS <= 0 {
		return nil
	}
	if b := l.hosts[key]; b != nil {
		return b
	}
	if len(l.hosts) >= runLimiterHostsMax {
		l.pruneLocked()
	}
	b := &tokenBucket{rps: l.cap.HostRPS, burst: l.cap.HostBurst, tokens: l.cap.HostBurst, last: now}
	l.hosts[key] = b
	return b
}

// pruneLocked makes room for one more per-host bucket, so a run that touches
// very many hosts does not grow its map without bound. It drops every bucket
// that has refilled to full. If none has (every host is saturated and in
// deficit), it still drops one, the least recently used, so the map is always
// bounded; that host gets a fresh bucket on its next request, at worst
// momentarily looser for that one host. l.mu is held.
func (l *RunLimiter) pruneLocked() {
	now := l.now()
	freed := false
	var lruKey string
	var lruLast time.Time
	have := false
	for key, b := range l.hosts {
		if b.tokens+now.Sub(b.last).Seconds()*b.rps >= b.burst {
			delete(l.hosts, key)
			freed = true
			continue
		}
		if !have || b.last.Before(lruLast) {
			lruKey, lruLast, have = key, b.last, true
		}
	}
	if !freed && have {
		delete(l.hosts, lruKey)
	}
}

// reserve takes one token from b at now and returns the wait until that token is
// free. A nil bucket is off: no wait, nothing taken. l.mu is held.
func reserve(b *tokenBucket, now time.Time) time.Duration {
	if b == nil {
		return 0
	}
	b.tokens = math.Min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rps)
	b.last = now
	b.tokens--
	if b.tokens >= 0 {
		return 0
	}
	// Guard the float-to-Duration conversion: a pathologically small rps makes
	// the wait exceed the range of time.Duration, which would wrap to a negative
	// value and read as immediate admission, silently disabling the cap. Clamp an
	// unrepresentable wait to the maximum Duration, so it is refused, never admitted.
	secs := -b.tokens / b.rps
	if secs >= float64(math.MaxInt64)/float64(time.Second) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(secs * float64(time.Second))
}

// unreserve gives back the token reserve took, exactly, since no other
// goroutine runs between the two under l.mu. A nil bucket took nothing.
func unreserve(b *tokenBucket) {
	if b != nil {
		b.tokens++
	}
}

// Reserve asks for one token from each active bucket for hostKey. When both are
// free within MaxWait it takes them and returns the wait the caller must sleep
// before sending (zero when a token was free at once) with ok true. When the
// combined wait is longer than MaxWait it takes nothing and returns ok false
// with retryAfter, the wait a later caller would have faced. Off: zero, zero,
// true. Reserve does not sleep; Acquire wraps it with the bounded sleep.
func (l *RunLimiter) Reserve(hostKey string) (wait, retryAfter time.Duration, ok bool) {
	if l == nil || l.cap.off() {
		return 0, 0, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	host := l.hostBucket(hostKey, now)
	wRun := reserve(l.run, now)
	wHost := reserve(host, now)
	wait = wRun
	if wHost > wait {
		wait = wHost
	}
	if wait <= l.cap.MaxWait {
		return wait, 0, true
	}
	// Refused: return both tokens so the next caller is not charged for this one.
	unreserve(l.run)
	unreserve(host)
	return 0, wait, false
}

// Acquire reserves a slot for hostKey and waits the bounded time for it. It
// returns nil to send the request, ErrRateLimited (with retryAfter set, for a
// Retry-After header) to refuse it, or ctx.Err() when the caller went away
// during the wait. On a refusal or a cancellation the request is never sent, so
// a capped run never sends over the cap. Off: nil at once.
func (l *RunLimiter) Acquire(ctx context.Context, hostKey string) (retryAfter time.Duration, err error) {
	wait, retryAfter, ok := l.Reserve(hostKey)
	if !ok {
		return retryAfter, ErrRateLimited
	}
	if wait <= 0 {
		return 0, nil
	}
	if err := sleep(ctx, wait); err != nil {
		// The caller left while waiting. Nothing is sent; the reserved token is
		// left spent, which only makes the cap more conservative.
		return 0, err
	}
	return 0, nil
}

// ReserveConn asks for one token from the run-wide connection bucket, the same
// shape as Reserve but for opening a connection rather than sending a request.
// The connection bucket off (ConnRPS at or below zero): zero, zero, true.
func (l *RunLimiter) ReserveConn() (wait, retryAfter time.Duration, ok bool) {
	if l == nil || l.conn == nil {
		return 0, 0, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	wait = reserve(l.conn, l.now())
	if wait <= l.cap.MaxWait {
		return wait, 0, true
	}
	unreserve(l.conn)
	return 0, wait, false
}

// ConnAcquire reserves a connection-open slot and waits the bounded time for it,
// the connection-bucket counterpart of Acquire. It returns nil to open the
// connection, ErrRateLimited (with retryAfter) to refuse it, or ctx.Err() when
// the caller went away. The connection bucket off: nil at once.
func (l *RunLimiter) ConnAcquire(ctx context.Context) (retryAfter time.Duration, err error) {
	wait, retryAfter, ok := l.ReserveConn()
	if !ok {
		return retryAfter, ErrRateLimited
	}
	if wait <= 0 {
		return 0, nil
	}
	if err := sleep(ctx, wait); err != nil {
		return 0, err
	}
	return 0, nil
}

// sleep waits for d or until ctx ends, whichever is first.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RetryAfterSeconds renders d for a Retry-After header: whole seconds, rounded
// up, and at least 1 when d is positive. A zero or negative d renders "0".
func RetryAfterSeconds(d time.Duration) string {
	if d <= 0 {
		return "0"
	}
	// Round up without overflowing: for a d near the maximum Duration, adding
	// time.Second-1 would wrap. Divide first, then add one only for a remainder.
	secs := int64(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	if secs < 1 {
		secs = 1
	}
	return strconv.FormatInt(secs, 10)
}
