package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/traffic"
)

// linkWarning is one asynchronous advisory produced by the traffic observer.
type linkWarning struct {
	stagnation *traffic.StagnationEvent
	health     *traffic.TargetHealthEvent
}

// stagnationLink connects the traffic observer to the stagnation and
// target-health trackers and dispatches warnings asynchronously, keeping the
// capture path non-blocking.
type stagnationLink struct {
	m       *Manager
	tracker *traffic.StagnationTracker
	health  *traffic.TargetHealthTracker
	mu      sync.Mutex
	queue   []linkWarning
	wake    chan struct{}
	sem     chan struct{}
	wg      sync.WaitGroup
	done    chan struct{}
	closed  bool
}

func newStagnationLink(m *Manager, tracker *traffic.StagnationTracker) *stagnationLink {
	l := &stagnationLink{
		m: m, tracker: tracker, health: traffic.NewTargetHealthTracker(),
		wake: make(chan struct{}, 1), sem: make(chan struct{}, 4), done: make(chan struct{}),
	}
	go l.run()
	return l
}

func (l *stagnationLink) signalLocked() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *stagnationLink) run() {
	defer close(l.done)
	for {
		l.mu.Lock()
		if len(l.queue) == 0 {
			if l.closed {
				l.mu.Unlock()
				return
			}
			l.mu.Unlock()
			<-l.wake
			continue
		}
		w := l.queue[0]
		l.queue = l.queue[1:]
		l.mu.Unlock()
		l.sem <- struct{}{}
		go func(w linkWarning) {
			defer func() {
				<-l.sem
				l.wg.Done()
			}()
			l.handleQueued(w)
		}(w)
	}
}

func (l *stagnationLink) stop() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		<-l.done
		l.wg.Wait()
		return
	}
	l.closed = true
	l.signalLocked()
	l.mu.Unlock()
	<-l.done
	l.wg.Wait()
}

func (l *stagnationLink) wait() {
	l.wg.Wait()
}

// startStagnation attaches the detector to the traffic observer. It runs
// independently of JEPA and does nothing when there is no traffic store.
func (m *Manager) startStagnation() {
	if m.traffic == nil {
		return
	}
	l := newStagnationLink(m, traffic.NewStagnationTracker(0))
	m.stagnation = l
	m.traffic.AddObserver(l.observed)
	m.traffic.AddTransportObserver(l.observedTransport)
}

func (l *stagnationLink) observed(o traffic.Observed) {
	if l == nil || o.TaskID == "" {
		return
	}
	if _, err := strconv.ParseInt(o.TaskID, 10, 64); err != nil {
		return
	}
	host := o.Host
	if host == "" {
		host = o.Template
	}
	contentType := o.RespHeader.Get("Content-Type")
	sh := jepa.ShapeOf(o.Status, contentType, jepaHeaders(o.RespHeader), o.RespBody, nil)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	ev := l.tracker.Observe(traffic.StagnationSample{
		TaskID: o.TaskID, Host: host, Method: o.Method, Template: o.Template,
		ExchangeID: o.ID, StatusCode: o.Status, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP,
		ContentType: contentType, Body: o.RespBody, BodyTruncated: o.RespBodyTruncated,
	})
	if ev.Warn {
		evCopy := ev
		l.wg.Add(1)
		l.queue = append(l.queue, linkWarning{stagnation: &evCopy})
		l.signalLocked()
	}
	if l.health != nil {
		hev, warn := l.health.Observe(traffic.TargetHealthSample{
			TaskID: o.TaskID, Host: o.Host, Method: o.Method, Template: o.Template,
			StatusCode: o.Status, ExchangeID: o.ID,
		})
		if warn {
			hevCopy := hev
			l.wg.Add(1)
			l.queue = append(l.queue, linkWarning{health: &hevCopy})
			l.signalLocked()
		}
	}
	l.mu.Unlock()
}

// observedTransport feeds task-attributed transport failures that produced no
// response (for example a wire tool connection error) into the health tracker.
func (l *stagnationLink) observedTransport(o traffic.Observed) {
	if l == nil || o.TaskID == "" || l.health == nil {
		return
	}
	if _, err := strconv.ParseInt(o.TaskID, 10, 64); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	hev, warn := l.health.Observe(traffic.TargetHealthSample{
		TaskID: o.TaskID, Host: o.Host, Method: o.Method, Template: o.Template,
		StatusCode: 0, ExchangeID: o.ID,
	})
	if warn {
		hevCopy := hev
		l.wg.Add(1)
		l.queue = append(l.queue, linkWarning{health: &hevCopy})
		l.signalLocked()
	}
}

func (l *stagnationLink) handleQueued(w linkWarning) {
	switch {
	case w.stagnation != nil:
		l.handleStagnation(*w.stagnation)
	case w.health != nil:
		l.handleTargetHealth(*w.health)
	}
}

func (l *stagnationLink) handleStagnation(ev traffic.StagnationEvent) {
	if l == nil || l.m == nil {
		return
	}
	msg := stagnationWarningText(ev)
	taskID, err := strconv.ParseInt(ev.Key.TaskID, 10, 64)
	if err == nil && taskID > 0 && l.m.assets != nil {
		// Frontier marking is best effort: goal-mode tasks have no
		// coverage_frontier rows, so MarkFrontierStalled returns 0 there and
		// must never silence the worker warning.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, markErr := l.m.assets.MarkFrontierStalled(ctx, taskID, ev.Key.Host, ev.Key.Template, ev.ExchangeID)
		cancel()
		if markErr != nil {
			log.Printf("[stagnation] task %d: mark frontier stalled (best effort): %v", taskID, markErr)
		}
	}
	if l.tracker != nil && !l.tracker.EventCurrent(ev) {
		// Progress or a changing oracle arrived after the tier event was
		// queued; do not veto a later call with a stale warning.
		return
	}
	if e := l.m.engine.Load(); e != nil {
		e.WarnTask(ev.Key.TaskID, msg)
	}
}

func (l *stagnationLink) handleTargetHealth(ev traffic.TargetHealthEvent) {
	if l == nil || l.m == nil {
		return
	}
	if l.health != nil && !l.health.EventCurrent(ev) {
		// Recovery or a newer outage was observed while this event waited in
		// the queue; do not publish a stale warning or hint.
		return
	}
	msg := targetHealthWarningText(ev)
	if e := l.m.engine.Load(); e != nil {
		e.WarnTask(ev.TaskID, msg)
	}
	taskID, err := strconv.ParseInt(ev.TaskID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	t, ok := l.m.Task(ev.TaskID)
	if !ok || t == nil || t.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	persisted := true
	if _, err := t.Store.AddNodeContext(ctx, db.KindHint, map[string]any{
		"text": msg, "source": "target_health",
	}, 0, "active", "target_health", nil); err != nil {
		// Still wake the planner with the warning text when persistence failed;
		// the worker warning is already queued and retrying on every outage
		// warning would duplicate it.
		persisted = false
		log.Printf("[target-health] task %d: write planner hint: %v", taskID, err)
	}
	if !persisted && l.health != nil && !l.health.EventCurrent(ev) {
		// The host recovered while the failed hint write was waiting; do not
		// deliver the stale outage warning to the planner.
		return
	}
	if persisted {
		t.NotifyHint("target_health", []string{msg})
	} else {
		t.NotifyTransientHint("target_health", []string{msg})
	}
}

func stagnationWarningText(ev traffic.StagnationEvent) string {
	method := oneLineBounded(ev.Key.Method, 16)
	template := oneLineBounded(ev.Key.Template, 120)
	return fmt.Sprintf("Endpoint %s %s repeated the same status class and response structure %d times in a row without a new signature (warning tier %d, archived exchange %s). Vary one input or change approach instead of repeating the request; record a negative fact if the direction is exhausted.",
		method, template, ev.Consecutive, ev.Tier, oneLineBounded(ev.ExchangeID, 32))
}

func targetHealthWarningText(ev traffic.TargetHealthEvent) string {
	statusText := fmt.Sprintf("HTTP %d", ev.LastStatusCode)
	if ev.LastStatusCode == 0 {
		statusText = "transport error"
	}
	shown := make([]string, 0, 4)
	for _, route := range ev.Routes {
		if len(shown) == 4 {
			break
		}
		if r := oneLineBounded(route, 80); r != "" {
			shown = append(shown, r)
		}
	}
	routeText := strings.Join(shown, ", ")
	if len(ev.Routes) > len(shown) {
		routeText += fmt.Sprintf(", +%d more", len(ev.Routes)-len(shown))
	}
	return fmt.Sprintf("[Target health] Target host %s returned %d consecutive gateway/failure responses across %d distinct routes (%s; last %s, exchange %s). The service may have crashed or become unavailable: verify the target is still reachable with one read-only request before continuing, and if it is down stop blind fuzzing and record the outage as a fact.",
		oneLineBounded(ev.Host, 120), ev.Consecutive, len(ev.Routes), routeText, statusText, oneLineBounded(ev.LastExchangeID, 32))
}

func oneLineBounded(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}
