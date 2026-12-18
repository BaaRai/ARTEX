package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/traffic"
)

// stagnationLink connects the traffic observer to the stagnation tracker and
// dispatches tier warnings asynchronously, keeping the capture path non-blocking.
type stagnationLink struct {
	m       *Manager
	tracker *traffic.StagnationTracker
	mu      sync.Mutex
	queue   chan traffic.StagnationEvent
	wg      sync.WaitGroup
	done    chan struct{}
	closed  bool
}

func newStagnationLink(m *Manager, tracker *traffic.StagnationTracker) *stagnationLink {
	l := &stagnationLink{m: m, tracker: tracker, queue: make(chan traffic.StagnationEvent, 256), done: make(chan struct{})}
	go l.run()
	return l
}

func (l *stagnationLink) run() {
	defer close(l.done)
	for ev := range l.queue {
		l.handle(ev)
		l.wg.Done()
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
		return
	}
	l.closed = true
	close(l.queue)
	l.mu.Unlock()
	<-l.done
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
		l.wg.Add(1)
		select {
		case l.queue <- ev:
		default:
			l.wg.Done()
		}
	}
	l.mu.Unlock()
}

func (l *stagnationLink) handle(ev traffic.StagnationEvent) {
	if l == nil || l.m == nil {
		return
	}
	msg := stagnationWarningText(ev)
	if e := l.m.engine.Load(); e != nil {
		e.WarnTask(ev.Key.TaskID, msg)
	}
	taskID, err := strconv.ParseInt(ev.Key.TaskID, 10, 64)
	if err != nil || taskID <= 0 || l.m.assets == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := l.m.assets.MarkFrontierStalled(ctx, taskID, ev.Key.Host, ev.Key.Template, ev.ExchangeID); err != nil {
		log.Printf("[stagnation] task %d: mark frontier stalled: %v", taskID, err)
	}
}

func stagnationWarningText(ev traffic.StagnationEvent) string {
	method := oneLineBounded(ev.Key.Method, 16)
	template := oneLineBounded(ev.Key.Template, 120)
	return fmt.Sprintf("Endpoint %s %s repeated the same status class and response structure %d times in a row without a new signature (warning tier %d, archived exchange %s). Vary one input or change approach instead of repeating the request; record a negative fact if the direction is exhausted.",
		method, template, ev.Consecutive, ev.Tier, oneLineBounded(ev.ExchangeID, 32))
}

func oneLineBounded(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}
