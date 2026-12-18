package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/traffic"
)

// stagnationLink connects the traffic observer to the stagnation tracker and
// dispatches tier warnings asynchronously, keeping the capture path non-blocking.
type stagnationLink struct {
	m       *Manager
	tracker *traffic.StagnationTracker
}

// startStagnation attaches the detector to the traffic observer. It runs
// independently of JEPA and does nothing when there is no traffic store.
func (m *Manager) startStagnation() {
	if m.traffic == nil {
		return
	}
	l := &stagnationLink{m: m, tracker: traffic.NewStagnationTracker(0)}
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
	ev := l.tracker.Observe(traffic.StagnationSample{
		TaskID: o.TaskID, Host: host, Method: o.Method, Template: o.Template,
		ExchangeID: o.ID, StatusCode: o.Status, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP,
		ContentType: contentType, Body: o.RespBody,
	})
	if ev.Warn {
		go l.handle(ev)
	}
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
