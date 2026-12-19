package traffic

import (
	"sort"
	"strings"
	"sync"
)

const (
	// TargetHealthMinFailures is how many consecutive gateway/transport
	// failures a previously healthy target host must accumulate before the
	// tracker raises a warning.
	TargetHealthMinFailures = 15
	// TargetHealthMinRoutes requires the failing requests to span more than one
	// route, so a single deliberately broken endpoint does not look like an
	// outage of the whole host.
	TargetHealthMinRoutes = 2
	maxTargetHealthHosts  = 1024
)

// TargetHealthSample is one response observed for a task target host. A
// StatusCode of 0 means the request failed at the transport level.
type TargetHealthSample struct {
	TaskID     string
	Host       string
	Method     string
	Template   string
	StatusCode int
	ExchangeID string
}

// TargetHealthEvent reports that a target host which previously answered
// normally has now produced a consecutive run of gateway/transport failures
// across at least two routes.
type TargetHealthEvent struct {
	TaskID         string
	Host           string
	Outage         uint64
	Consecutive    int
	Routes         []string
	LastStatusCode int
	LastExchangeID string
}

type targetHealthKey struct {
	taskID string
	host   string
}

type targetHealthState struct {
	hasHealthy     bool
	failures       int
	outage         uint64
	routes         map[string]struct{}
	warned         bool
	lastStatus     int
	lastExchangeID string
}

// TargetHealthTracker detects a target that answered normally and then turned
// into a sustained gateway/transport failure (for example a crashed service
// behind a proxy returning 502). It is keyed by (task, host:port) and warns
// once per outage until the host answers normally again.
type TargetHealthTracker struct {
	mu         sync.Mutex
	hosts      map[targetHealthKey]*targetHealthState
	nextOutage uint64
}

// NewTargetHealthTracker builds an empty target-health tracker.
func NewTargetHealthTracker() *TargetHealthTracker {
	return &TargetHealthTracker{hosts: map[targetHealthKey]*targetHealthState{}}
}

func targetGatewayOrTransportFailure(status int) bool {
	return status == 0 || status == 502 || status == 503 || status == 504
}

func targetHealthyResponse(status int) bool {
	return status > 0 && status < 500
}

// Observe records one sample and reports a warning when the failure threshold
// is first crossed for that host.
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
	st.lastStatus = s.StatusCode
	st.lastExchangeID = s.ExchangeID

	if !targetGatewayOrTransportFailure(s.StatusCode) {
		// Any non-failure response breaks the consecutive run. Only a real
		// status below 500 marks the host as previously healthy and re-arms
		// the once-per-outage warning.
		st.failures = 0
		st.routes = nil
		if targetHealthyResponse(s.StatusCode) {
			st.hasHealthy = true
			st.warned = false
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
	return st != nil && st.outage == outage && st.warned
}
