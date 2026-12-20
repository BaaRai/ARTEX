package traffic

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/jepa"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	// BashPreemptRepeatEnv configures how many consecutive stagnant responses
	// on one endpoint stop an active Bash tool call.
	BashPreemptRepeatEnv     = "ARTEX_BASH_PREEMPT_REPEAT"
	defaultBashPreemptRepeat = 80
	bashPreemptDurationKeep  = 64
	bashPreemptLatencyWarmup = 8
	bashPreemptMaxEndpoints  = 64
	bashPreemptMaxBodyBytes  = 64 << 10 // matches Observed body cap
)

// BashPreemptRepeat returns ARTEX_BASH_PREEMPT_REPEAT, defaulting to 80 when
// unset or invalid.
func BashPreemptRepeat() int {
	raw := strings.TrimSpace(os.Getenv(BashPreemptRepeatEnv))
	if raw == "" {
		return defaultBashPreemptRepeat
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 1000000 {
		return defaultBashPreemptRepeat
	}
	return n
}

type bashEndpointKey struct {
	Host     string
	Method   string
	Template string
}

func bashKeyFor(method string, u *url.URL) (bashEndpointKey, bool) {
	if u == nil || strings.TrimSpace(u.Host) == "" {
		return bashEndpointKey{}, false
	}
	return bashEndpointKey{
		Host:     strings.ToLower(strings.TrimSpace(u.Host)),
		Method:   strings.ToUpper(strings.TrimSpace(method)),
		Template: db.TemplatePath(u.EscapedPath()),
	}, true
}

// BashLoopSample is one response attributed to a task while a Bash call is
// active. It carries no request headers or query string.
type BashLoopSample struct {
	TaskID        string
	ExchangeID    string
	Method        string
	Host          string
	Template      string
	Status        int
	ContentType   string
	Header        http.Header
	Body          []byte
	BodyTruncated bool
	DurationMS    int64
}

type bashEndpointState struct {
	has           bool
	statusClass   int
	status        int
	skeleton      string
	headerFP      string
	body          []byte
	contentType   string
	bodyTruncated bool
	lastExchange  string
	lastSeq       uint64
	streak        int
	durations     []int64
}

type bashPreemptInfo struct {
	Key        bashEndpointKey
	Status     int
	Skeleton   string
	HeaderFP   string
	Count      int
	Threshold  int
	ExchangeID string
}

type BashLoopCall struct {
	id        uint64
	guard     *BashLoopGuard
	taskID    string
	cancel    func()
	finished  bool
	endpoints map[bashEndpointKey]*bashEndpointState
	preempted map[bashEndpointKey]bashPreemptInfo
	primary   *bashPreemptInfo
}

// BashLoopGuard tracks active Bash tool calls and their stagnant response
// streaks. The recording proxy feeds it every task-attributed response; once
// an active call crosses the threshold on one endpoint the guard cancels that
// call's context and answers its later requests on that endpoint with a
// synthetic 429 instead of contacting the target.
type BashLoopGuard struct {
	mu      sync.Mutex
	repeat  int
	nextID  uint64
	seq     uint64
	enabled atomic.Pointer[func() bool]
	wasOn   atomic.Bool
	calls   map[string]map[uint64]*BashLoopCall
}

// SetEnabled installs a live gate (nil = always enabled). Preemption is
// withdrawn immediately while the gate reports false, including on routes
// that were already attributed; disabling drops active call state so
// re-enabling cannot revive an old streak or refusal.
func (g *BashLoopGuard) SetEnabled(fn func() bool) {
	if g == nil {
		return
	}
	if fn == nil {
		g.wasOn.Store(true)
		g.enabled.Store(nil)
		return
	}
	g.wasOn.Store(true)
	wrapped := func() bool {
		on := fn()
		if on {
			g.wasOn.Store(true)
			return true
		}
		if g.wasOn.Swap(false) {
			g.ResetCalls()
		}
		return false
	}
	g.enabled.Store(&wrapped)
}

// ResetCalls drops every registered call and its preemption state. Capture
// transitions call it so re-enabling cannot revive an old streak or refusal.
func (g *BashLoopGuard) ResetCalls() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.calls = map[string]map[uint64]*BashLoopCall{}
	g.mu.Unlock()
}

func (g *BashLoopGuard) enabledNow() bool {
	if g == nil {
		return false
	}
	fn := g.enabled.Load()
	return fn == nil || (*fn)()
}

// NewBashLoopGuard builds a guard using BashPreemptRepeat.
func NewBashLoopGuard() *BashLoopGuard {
	return newBashLoopGuard(BashPreemptRepeat())
}

var bashLoopGuards sync.Map // *Traffic -> *BashLoopGuard

// BashLoopGuard returns this Traffic's guard, creating it on first use.
func (t *Traffic) BashLoopGuard() *BashLoopGuard {
	if t == nil {
		return nil
	}
	if v, ok := bashLoopGuards.Load(t); ok {
		return v.(*BashLoopGuard)
	}
	g := NewBashLoopGuard()
	actual, _ := bashLoopGuards.LoadOrStore(t, g)
	return actual.(*BashLoopGuard)
}

func (t *Traffic) bashLoopGuardIfSet() *BashLoopGuard {
	if t == nil {
		return nil
	}
	if v, ok := bashLoopGuards.Load(t); ok {
		return v.(*BashLoopGuard)
	}
	return nil
}

// releaseBashLoopGuard drops this Traffic's guard from the global registry so a
// closed recorder does not stay reachable for the process lifetime.
func (t *Traffic) releaseBashLoopGuard() {
	if t != nil {
		bashLoopGuards.Delete(t)
	}
}

// newEndpointLocked returns a fresh endpoint state for key, evicting the least
// recently observed endpoint when the call already holds the configured cap.
// Callers hold g.mu.
func (g *BashLoopGuard) newEndpointLocked(call *BashLoopCall, key bashEndpointKey) *bashEndpointState {
	if len(call.endpoints) >= bashPreemptMaxEndpoints {
		var oldestKey bashEndpointKey
		var oldestSeq uint64
		first := true
		for k, v := range call.endpoints {
			if first || v.lastSeq < oldestSeq {
				oldestKey, oldestSeq, first = k, v.lastSeq, false
			}
		}
		if !first {
			delete(call.endpoints, oldestKey)
		}
	}
	st := &bashEndpointState{}
	call.endpoints[key] = st
	return st
}

func newBashLoopGuard(repeat int) *BashLoopGuard {
	if repeat < 1 {
		repeat = defaultBashPreemptRepeat
	}
	return &BashLoopGuard{repeat: repeat, calls: map[string]map[uint64]*BashLoopCall{}}
}

// BeginBashCall registers an active Bash call for taskID and returns its
// handle. cancel is called at most once when the call crosses the repeat
// threshold on an endpoint.
func (g *BashLoopGuard) BeginBashCall(taskID string, cancel func()) *BashLoopCall {
	if g == nil || !g.enabledNow() {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nextID++
	call := &BashLoopCall{
		id: g.nextID, guard: g, taskID: taskID, cancel: cancel,
		endpoints: map[bashEndpointKey]*bashEndpointState{},
		preempted: map[bashEndpointKey]bashPreemptInfo{},
	}
	if taskID != "" {
		if g.calls == nil {
			g.calls = map[string]map[uint64]*BashLoopCall{}
		}
		if g.calls[taskID] == nil {
			g.calls[taskID] = map[uint64]*BashLoopCall{}
		}
		g.calls[taskID][call.id] = call
	}
	return call
}

// Finish unregisters the call and returns its compact preemption digest when
// the call was preempted, or "" otherwise.
func (c *BashLoopCall) Finish() string {
	if c == nil || c.guard == nil {
		return ""
	}
	g := c.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	if c.finished {
		return ""
	}
	c.finished = true
	if calls := g.calls[c.taskID]; calls != nil {
		delete(calls, c.id)
		if len(calls) == 0 {
			delete(g.calls, c.taskID)
		}
	}
	if c.primary == nil {
		return ""
	}
	return bashPreemptDigest(*c.primary)
}

// ObserveResponse records one response against every active Bash call of its
// task and preempts a call when one endpoint reaches the configured threshold.
func (g *BashLoopGuard) ObserveResponse(s BashLoopSample) {
	if g == nil || !g.enabledNow() {
		return
	}
	taskID := strings.TrimSpace(s.TaskID)
	if taskID == "" {
		return
	}
	key := bashEndpointKey{
		Host: strings.ToLower(strings.TrimSpace(s.Host)), Method: strings.ToUpper(strings.TrimSpace(s.Method)),
		Template: strings.TrimSpace(s.Template),
	}
	if key.Host == "" {
		return
	}
	mime := strings.TrimSpace(s.ContentType)
	if mime == "" && s.Header != nil {
		mime = s.Header.Get("Content-Type")
	}
	sh := jepa.ShapeOf(s.Status, mime, jepaHeaders(s.Header), s.Body, nil)
	statusClass := 0
	if s.Status >= 100 && s.Status < 600 {
		statusClass = s.Status / 100
	}
	var cancels []func()
	g.mu.Lock()
	for _, call := range g.calls[taskID] {
		if call == nil || call.finished {
			continue
		}
		st := call.endpoints[key]
		if st == nil {
			st = g.newEndpointLocked(call, key)
		}
		g.seq++
		st.lastSeq = g.seq
		bodyTruncated := s.BodyTruncated
		curBody := s.Body
		if len(curBody) > bashPreemptMaxBodyBytes {
			curBody = curBody[:bashPreemptMaxBodyBytes]
			bodyTruncated = true
		}
		sigChanged := !st.has || st.statusClass != statusClass || st.skeleton != sh.Skeleton || st.headerFP != sh.HeaderFP
		novel := sigChanged
		if !novel && s.Status == 200 && st.status == 200 && st.skeleton == sh.Skeleton {
			if s.BodyTruncated || st.bodyTruncated {
				// A truncated body cannot prove the response is unchanged, so it
				// breaks the stagnant streak instead of counting toward it.
				novel = true
			} else {
				delta := CompactOKValues(st.body, curBody, mime)
				if len(delta.ChangedFields) > 0 || delta.Truncated {
					novel = true
				}
			}
		}
		if !novel && len(st.durations) >= bashPreemptLatencyWarmup {
			med := bashMedianInt64(st.durations)
			limit := med * 3
			if alt := med + 250; alt > limit {
				limit = alt
			}
			if s.DurationMS > limit {
				novel = true
			}
		}
		st.durations = appendBoundedDuration(st.durations, s.DurationMS, bashPreemptDurationKeep)
		if sigChanged {
			st.streak = 1
		} else if novel {
			st.streak = 0
		} else {
			st.streak++
		}
		st.has = true
		st.statusClass = statusClass
		st.status = s.Status
		st.skeleton = sh.Skeleton
		st.headerFP = sh.HeaderFP
		st.body = append(st.body[:0], curBody...)
		st.contentType = mime
		st.bodyTruncated = bodyTruncated
		st.lastExchange = s.ExchangeID
		if st.streak >= g.repeat {
			if _, already := call.preempted[key]; !already {
				info := bashPreemptInfo{
					Key: key, Status: s.Status, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP,
					Count: st.streak, Threshold: g.repeat, ExchangeID: s.ExchangeID,
				}
				call.preempted[key] = info
				if call.primary == nil {
					copy := info
					call.primary = &copy
				}
				if call.cancel != nil {
					cancels = append(cancels, call.cancel)
					call.cancel = nil
				}
			}
		}
	}
	g.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// PreemptResponse returns the synthetic 429 for a request on an endpoint where
// an active Bash call of taskID was preempted, or nil.
func (g *BashLoopGuard) PreemptResponse(taskID, method string, u *url.URL) *mproxy.Response {
	if g == nil || !g.enabledNow() {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil
	}
	key, ok := bashKeyFor(method, u)
	if !ok {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, call := range g.calls[taskID] {
		if call == nil || call.finished {
			continue
		}
		if info, ok := call.preempted[key]; ok {
			body := fmt.Sprintf("[ARTEX-PROXY: loop preempted after %d identical responses]", info.Threshold)
			return &mproxy.Response{
				StatusCode: http.StatusTooManyRequests,
				Header: http.Header{
					"Content-Type":   []string{"text/plain; charset=utf-8"},
					"Content-Length": []string{strconv.Itoa(len(body))},
				},
				Body: []byte(body),
			}
		}
	}
	return nil
}

// observeRecorded feeds one recorded proxy exchange into the guard.
func (g *BashLoopGuard) observeRecorded(id, taskID string, rq requestView, rs responseView, durationMs int64) {
	if g == nil || id == "" || taskID == "" || rq.url == nil {
		return
	}
	key, ok := bashKeyFor(rq.method, rq.url)
	if !ok {
		return
	}
	body, truncated := observedBodyWithTruncation(rs.header, rs.body)
	mime := ""
	if rs.header != nil {
		mime = rs.header.Get("Content-Type")
	}
	g.ObserveResponse(BashLoopSample{
		TaskID: taskID, ExchangeID: id, Method: key.Method, Host: key.Host, Template: key.Template,
		Status: rs.status, ContentType: mime, Header: rs.header, Body: body, BodyTruncated: truncated,
		DurationMS: durationMs,
	})
}

func jepaHeaders(h http.Header) []jepa.Header {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []jepa.Header
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, jepa.Header{Name: k, Value: v})
		}
	}
	return out
}

func bashMedianInt64(values []int64) int64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]int64(nil), values...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func appendBoundedDuration(values []int64, v int64, max int) []int64 {
	if max < 1 {
		max = 1
	}
	if len(values) >= max {
		copy(values, values[len(values)-max+1:])
		values = values[:max-1]
	}
	return append(values, v)
}

func bashPreemptDigest(info bashPreemptInfo) string {
	method := boundedOneLine(info.Key.Method, 16)
	template := boundedOneLine(info.Key.Template, 120)
	host := boundedOneLine(info.Key.Host, 120)
	skeleton := boundedOneLine(info.Skeleton, 64)
	exchange := boundedOneLine(info.ExchangeID, 32)
	return fmt.Sprintf("[ARTEX proxy loop preemption] Endpoint %s %s%s stagnated for %d identical responses (status %d, skeleton %s, last exchange_id %s). The Bash command was stopped; change angle or input instead of repeating it, and record a negative fact if this direction is exhausted.",
		method, host, template, info.Count, info.Status, skeleton, exchange)
}

func boundedOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max > 0 && len(s) > max {
		s = s[:max]
	}
	return s
}
