package traffic

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// TargetHealthMinFailures is how many consecutive gateway failures a
	// previously healthy target host must accumulate before the tracker raises
	// a warning for application 502/503/504 responses.
	TargetHealthMinFailures = 15
	// TargetHealthMinRoutes requires the failing gateway responses to span more
	// than one route, so a single deliberately broken endpoint does not look
	// like an outage of the whole host.
	TargetHealthMinRoutes = 2
	// TargetHealthTransportMinFailures is how many transport failures a target
	// host:port must accumulate within TargetHealthTransportWindow, after it has
	// answered a healthy response, before the transport warning fires.
	TargetHealthTransportMinFailures = 5
	// TargetHealthTransportWindow bounds the transport warning counter.
	TargetHealthTransportWindow = 30 * time.Second
	// TargetHealthTransportEscalateFailures is how many additional transport
	// failures within TargetHealthTransportEscalateWindow escalate a warned host
	// to unreachable.
	TargetHealthTransportEscalateFailures = 10
	// TargetHealthTransportEscalateWindow bounds the additional-failure window.
	TargetHealthTransportEscalateWindow = 15 * time.Second
	// targetHealthTransportDedupWindow merges the same failure reported by the
	// recording proxy and the sandbox egress audit (or another transport source).
	// Exact EventIDs remain deduplicated regardless of time.
	targetHealthTransportDedupWindow = time.Second
	maxTargetHealthHosts             = 1024
)

// TargetHealthSample is one response or transport failure observed for a task
// target host. StatusCode 0 means a transport failure without an HTTP response.
// Transport marks a failure from the transport path (proxy dial/CONNECT/request
// error, wire tool, or egress audit) rather than an application HTTP response.
// At is the event time; zero uses the tracker clock.
type TargetHealthSample struct {
	TaskID     string
	Host       string
	Method     string
	Template   string
	StatusCode int
	ExchangeID string
	Transport  bool
	Source     string
	At         time.Time
}

// TargetHealthEvent reports an outage warning. The historical gateway path
// warns after 15 consecutive 502/503/504 responses across at least two routes.
// The transport path warns after 5 transport failures in 30s on a host:port
// that has answered healthily, then reports Unreachable after 10 additional
// failures in 15s without any successful response.
type TargetHealthEvent struct {
	TaskID         string
	Host           string
	Outage         uint64
	Consecutive    int
	Routes         []string
	LastStatusCode int
	LastExchangeID string
	Transport      bool
	Unreachable    bool
}

type targetHealthKey struct {
	taskID string
	host   string
}

type transportFailureMark struct {
	at     time.Time
	source string
	id     string
}

type targetHealthState struct {
	hasHealthy     bool
	failures       int
	outage         uint64
	routes         map[string]struct{}
	warned         bool
	lastStatus     int
	lastExchangeID string

	// Host-level transport failure tracking, keyed by (task, host:port).
	transportRecent    []transportFailureMark
	transportSeen      map[string]time.Time
	transportWarned    bool
	transportWarnedAt  time.Time
	transportOutage    uint64
	transportEscalated bool
	escalationRecent   []time.Time
}

// TargetHealthTracker detects a target that answered normally and then turned
// into a sustained gateway or transport failure (for example a crashed service
// behind a proxy returning 502). It is keyed by (task, host:port) for transport
// failures and by (task, host) for application responses. Transport failures
// are never counted or escalated before a healthy baseline (<500 response).
type TargetHealthTracker struct {
	mu         sync.Mutex
	hosts      map[targetHealthKey]*targetHealthState
	nextOutage uint64
	now        func() time.Time
}

// NewTargetHealthTracker builds an empty target-health tracker.
func NewTargetHealthTracker() *TargetHealthTracker {
	return &TargetHealthTracker{hosts: map[targetHealthKey]*targetHealthState{}, now: time.Now}
}

func targetGatewayFailure(status int) bool {
	return status == 502 || status == 503 || status == 504
}

func targetHealthyResponse(status int) bool {
	return status > 0 && status < 500
}

func (t *TargetHealthTracker) nowTime() time.Time {
	if t != nil && t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *TargetHealthTracker) stateLocked(key targetHealthKey) *targetHealthState {
	if t.hosts == nil {
		t.hosts = map[targetHealthKey]*targetHealthState{}
	}
	st := t.hosts[key]
	if st == nil {
		if len(t.hosts) >= maxTargetHealthHosts {
			for k := range t.hosts {
				delete(t.hosts, k)
				break
			}
		}
		st = &targetHealthState{}
		t.hosts[key] = st
	}
	return st
}

// Observe records one application HTTP response and reports a warning when the
// gateway failure threshold is first crossed for that host.
func (t *TargetHealthTracker) Observe(s TargetHealthSample) (TargetHealthEvent, bool) {
	if t == nil {
		return TargetHealthEvent{}, false
	}
	taskID := strings.TrimSpace(s.TaskID)
	host := strings.ToLower(strings.TrimSpace(s.Host))
	if taskID == "" || host == "" {
		return TargetHealthEvent{}, false
	}
	key := targetHealthKey{taskID: taskID, host: host}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.stateLocked(key)
	st.lastStatus = s.StatusCode
	st.lastExchangeID = s.ExchangeID

	if !targetGatewayFailure(s.StatusCode) {
		// Any non-gateway response breaks the consecutive gateway run. Only a
		// real status below 500 marks the host healthy, resets any transport
		// outage, and re-arms the once-per-outage warning.
		st.failures = 0
		st.routes = nil
		if targetHealthyResponse(s.StatusCode) {
			st.hasHealthy = true
			st.warned = false
			st.transportWarned = false
			st.transportWarnedAt = time.Time{}
			st.transportOutage = 0
			st.transportEscalated = false
			st.transportRecent = nil
			st.escalationRecent = nil
			st.transportSeen = nil
		}
		return TargetHealthEvent{}, false
	}

	st.failures++
	route := strings.TrimSpace(s.Template)
	if route == "" {
		route = "/"
	}
	if method := strings.ToUpper(strings.TrimSpace(s.Method)); method != "" {
		route = method + " " + route
	}
	if st.routes == nil {
		st.routes = map[string]struct{}{}
	}
	if len(st.routes) < 64 {
		st.routes[route] = struct{}{}
	}
	if !st.hasHealthy || st.warned || st.failures < TargetHealthMinFailures || len(st.routes) < TargetHealthMinRoutes {
		return TargetHealthEvent{}, false
	}
	st.warned = true
	t.nextOutage++
	st.outage = t.nextOutage
	routes := make([]string, 0, len(st.routes))
	for r := range st.routes {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	return TargetHealthEvent{
		TaskID:         taskID,
		Host:           host,
		Outage:         st.outage,
		Consecutive:    st.failures,
		Routes:         routes,
		LastStatusCode: st.lastStatus,
		LastExchangeID: st.lastExchangeID,
	}, true
}

// canonicalTransportHost insists on an explicit host:port key so two ports of
// the same host can never share a transport counter, and a bare hostname never
// enters the transport path.
func canonicalTransportHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", false
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil || h == "" || p == "" {
		return "", false
	}
	return net.JoinHostPort(h, p), true
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func pruneTransportMarks(marks []transportFailureMark, now time.Time, window time.Duration) []transportFailureMark {
	out := marks[:0]
	for _, m := range marks {
		if now.Sub(m.at) <= window {
			out = append(out, m)
		}
	}
	return out
}

func pruneTimes(times []time.Time, now time.Time, window time.Duration) []time.Time {
	out := times[:0]
	for _, at := range times {
		if now.Sub(at) <= window {
			out = append(out, at)
		}
	}
	return out
}

// ObserveTransport records a transport failure (proxy CONNECT/request error,
// wire tool transport error, or egress audit error) keyed by (task, host:port).
// Failures before the host has answered with a <500 response are ignored, so
// port scans and SOCKS5 probing on an unproven endpoint never warn or escalate.
func (t *TargetHealthTracker) ObserveTransport(s TargetHealthSample) (TargetHealthEvent, bool) {
	if t == nil {
		return TargetHealthEvent{}, false
	}
	taskID := strings.TrimSpace(s.TaskID)
	host, ok := canonicalTransportHost(s.Host)
	if taskID == "" || !ok {
		return TargetHealthEvent{}, false
	}
	now := s.At
	if now.IsZero() {
		now = t.nowTime()
	}
	source := strings.TrimSpace(s.Source)
	if source == "" {
		source = "transport"
	}
	key := targetHealthKey{taskID: taskID, host: host}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[key]
	if st == nil || !st.hasHealthy {
		// Never store, count or escalate reconnaissance/connect errors before a
		// healthy response has been observed for this exact task and host:port.
		// Not creating a state here also keeps port scans from evicting real
		// target entries from the bounded tracker map.
		return TargetHealthEvent{}, false
	}
	st.lastStatus = s.StatusCode
	st.lastExchangeID = s.ExchangeID

	st.transportRecent = pruneTransportMarks(st.transportRecent, now, TargetHealthTransportWindow)
	if s.ExchangeID != "" {
		idKey := source + "\x00" + s.ExchangeID
		if seen, ok := st.transportSeen[idKey]; ok && absDuration(now.Sub(seen)) <= 2*TargetHealthTransportWindow {
			return TargetHealthEvent{}, false
		}
		if st.transportSeen == nil {
			st.transportSeen = map[string]time.Time{}
		}
		if len(st.transportSeen) >= 128 {
			for k, at := range st.transportSeen {
				if absDuration(now.Sub(at)) > 2*TargetHealthTransportWindow {
					delete(st.transportSeen, k)
				}
			}
			if len(st.transportSeen) >= 128 {
				clear(st.transportSeen)
			}
		}
		st.transportSeen[idKey] = now
	}
	// The recording proxy and the egress proxy can both report the same target
	// failure. Count a failure at most once when two different sources report
	// the same host:port inside the dedup window; exact duplicates from the same
	// source are handled by EventID above.
	for _, m := range st.transportRecent {
		if m.source != source && absDuration(now.Sub(m.at)) <= targetHealthTransportDedupWindow {
			return TargetHealthEvent{}, false
		}
	}

	st.transportRecent = append(st.transportRecent, transportFailureMark{at: now, source: source, id: s.ExchangeID})
	if !st.transportWarned {
		if len(st.transportRecent) < TargetHealthTransportMinFailures {
			return TargetHealthEvent{}, false
		}
		st.transportWarned = true
		st.transportWarnedAt = now
		st.escalationRecent = nil
		t.nextOutage++
		st.transportOutage = t.nextOutage
		return TargetHealthEvent{
			TaskID: taskID, Host: host, Outage: st.transportOutage,
			Consecutive: len(st.transportRecent), LastStatusCode: st.lastStatus,
			LastExchangeID: st.lastExchangeID, Transport: true,
		}, true
	}
	if st.transportEscalated {
		return TargetHealthEvent{}, false
	}
	st.escalationRecent = append(st.escalationRecent, now)
	st.escalationRecent = pruneTimes(st.escalationRecent, now, TargetHealthTransportEscalateWindow)
	if len(st.escalationRecent) < TargetHealthTransportEscalateFailures {
		return TargetHealthEvent{}, false
	}
	st.transportEscalated = true
	return TargetHealthEvent{
		TaskID: taskID, Host: host, Outage: st.transportOutage,
		Consecutive: len(st.escalationRecent), LastStatusCode: st.lastStatus,
		LastExchangeID: st.lastExchangeID, Transport: true, Unreachable: true,
	}, true
}

// EventCurrent reports whether ev still describes the host's current outage.
// A healthy or non-failure response resets the failure streak and advances the
// outage generation, so a queued event cannot publish after recovery.
func (t *TargetHealthTracker) EventCurrent(ev TargetHealthEvent) bool {
	return t.OutageCurrent(ev.TaskID, ev.Host, ev.Outage)
}

// OutageCurrent reports whether the given host outage generation is still the
// host's active warning outage.
func (t *TargetHealthTracker) OutageCurrent(taskID, host string, outage uint64) bool {
	if t == nil {
		return true
	}
	taskID = strings.TrimSpace(taskID)
	host = strings.ToLower(strings.TrimSpace(host))
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[targetHealthKey{taskID: taskID, host: host}]
	if st == nil {
		return false
	}
	if st.warned && st.outage == outage {
		return true
	}
	return st.transportWarned && st.transportOutage == outage
}
