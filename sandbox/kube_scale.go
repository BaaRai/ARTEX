package sandbox

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Scaling states, event kinds and reasons reported by GET /v1/tasks.
const (
	ScaleStateActive   = "active"
	ScaleStateStarting = "starting"
	ScaleStateQueued   = "queued"
	ScaleStateZero     = "scaled_to_zero"

	ScaleKindUp       = "scale_up"
	ScaleKindDown     = "scale_down"
	ScaleKindUpFailed = "scale_up_failed"

	ScaleReasonFirstExec = "first_exec"
	ScaleReasonResume    = "resume"
	ScaleReasonRecreate  = "recreate"
	ScaleReasonIdle      = "idle"
	ScaleReasonEvicted   = "evicted"
	ScaleReasonDeleted   = "deleted"

	// kubeScaleEventCap and kubeColdStartCap bound the history (in memory and
	// in the state file).
	kubeScaleEventCap = 100
	kubeColdStartCap  = 100
	// kubeQueueRetry re-checks a queued scale-up when no wake-up arrived (a
	// failed eviction leaves no signal). KubernetesBackend.queueRetry; tests
	// raise it so that wake-ups are the only way forward.
	kubeQueueRetry = time.Second
)

// kubeScaleState is the scaling bookkeeping of one task, guarded by
// KubernetesBackend.mu. An Exec holds a pointer to it from start to end, so a
// Delete in between marks the state instead of losing the in-flight count.
type kubeScaleState struct {
	inflight   int
	lastActive time.Time
	// active is true while the task holds a capacity slot: it has pods or is
	// about to get them.
	active   bool
	starting bool
	queued   bool
	// deleted is set by Delete; cancel is closed with it to abort a queued wait.
	deleted bool
	cancel  chan struct{}
}

// kubeSlotWaiter is one scale-up waiting for capacity. The queue is FIFO: only
// its head may take a slot or evict another task.
type kubeSlotWaiter struct {
	wake chan struct{}
}

func (b *KubernetesBackend) stateLocked(taskID string) *kubeScaleState {
	st := b.scale[taskID]
	if st == nil {
		st = &kubeScaleState{cancel: make(chan struct{}), lastActive: b.now()}
		b.scale[taskID] = st
	}
	return st
}

// beginExec counts an exec as in flight before it waits for the task lock, so a
// scale-down that is checking the task either sees it or has already taken the
// lock (the exec then scales the task back up).
func (b *KubernetesBackend) beginExec(taskID string) *kubeScaleState {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.stateLocked(taskID)
	st.inflight++
	st.lastActive = b.now()
	return st
}

func (b *KubernetesBackend) endExec(taskID string, st *kubeScaleState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st.inflight--
	st.lastActive = b.now()
	if st.inflight > 0 {
		return
	}
	// Nothing was created for it (bad request, capacity timeout): forget it.
	if !st.active && b.tasks[taskID] == nil && b.scale[taskID] == st {
		delete(b.scale, taskID)
	}
	// The task became evictable.
	b.wakeHeadLocked()
}

// hook runs the test hook, if any, at a named point. The caller holds no lock.
func (b *KubernetesBackend) hook(point, taskID string) {
	if b.testHook != nil {
		b.testHook(point, taskID)
	}
}

func (b *KubernetesBackend) wakeHeadLocked() {
	if len(b.waiters) == 0 {
		return
	}
	select {
	case b.waiters[0].wake <- struct{}{}:
	default:
	}
}

// activeLocked counts the capacity slots in use: tasks with pods or about to
// get them, plus deleted tasks whose pods are still going away.
func (b *KubernetesBackend) activeLocked() int {
	n := b.draining
	for _, st := range b.scale {
		if st.active {
			n++
		}
	}
	return n
}

func (b *KubernetesBackend) recordEventLocked(ev ScaleEvent) {
	switch ev.Kind {
	case ScaleKindUp:
		b.totals.ScaleUps++
	case ScaleKindDown:
		b.totals.ScaleDowns++
	case ScaleKindUpFailed:
		b.totals.ScaleUpFailures++
	}
	b.events = append(b.events, ev)
	if len(b.events) > kubeScaleEventCap {
		b.events = append(b.events[:0], b.events[len(b.events)-kubeScaleEventCap:]...)
	}
	if ev.Kind == ScaleKindUp && (ev.Reason == ScaleReasonFirstExec || ev.Reason == ScaleReasonResume) {
		b.coldStarts = append(b.coldStarts, ev.DurationMS)
		if len(b.coldStarts) > kubeColdStartCap {
			b.coldStarts = append(b.coldStarts[:0], b.coldStarts[len(b.coldStarts)-kubeColdStartCap:]...)
		}
	}
	b.markStateDirtyLocked()
}

// evictableLocked lists active tasks with no exec in flight, least recently
// used first.
func (b *KubernetesBackend) evictableLocked(except string) []string {
	var ids []string
	for id, st := range b.scale {
		if id != except && st.active && st.inflight == 0 && !st.starting {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, c := b.scale[ids[i]], b.scale[ids[j]]
		if !a.lastActive.Equal(c.lastActive) {
			return a.lastActive.Before(c.lastActive)
		}
		return ids[i] < ids[j]
	})
	return ids
}

// acquireSlot reserves a capacity slot for a task that is about to get pods. The
// caller holds the task's lock. At the cap it scales the least recently used
// idle task to zero; when every active task is busy it waits in FIFO order for
// up to QueueTimeout.
func (b *KubernetesBackend) acquireSlot(ctx context.Context, taskID string, st *kubeScaleState) (time.Duration, error) {
	if b.cfg.MaxActive <= 0 {
		b.mu.Lock()
		defer b.mu.Unlock()
		if st.deleted {
			return 0, fmt.Errorf("%w: task %s was deleted", ErrNotFound, taskID)
		}
		st.active = true
		return 0, nil
	}
	begin := b.now()
	var w *kubeSlotWaiter
	var timeout <-chan time.Time
	// leave runs with b.mu held on every way out of the queue.
	leave := func() {
		st.queued = false
		if w == nil {
			return
		}
		for i, q := range b.waiters {
			if q == w {
				b.waiters = append(b.waiters[:i], b.waiters[i+1:]...)
				break
			}
		}
		b.wakeHeadLocked()
	}
	for {
		b.mu.Lock()
		if st.deleted {
			leave()
			b.mu.Unlock()
			return 0, fmt.Errorf("%w: task %s was deleted while waiting for a sandbox slot", ErrNotFound, taskID)
		}
		if w == nil {
			if len(b.waiters) == 0 && b.activeLocked() < b.cfg.MaxActive {
				st.active = true
				b.mu.Unlock()
				return 0, nil
			}
			w = &kubeSlotWaiter{wake: make(chan struct{}, 1)}
			b.waiters = append(b.waiters, w)
			st.queued = true
			timer := time.NewTimer(b.cfg.QueueTimeout)
			defer timer.Stop()
			timeout = timer.C
		}
		var victims []string
		if b.waiters[0] == w {
			if b.activeLocked() < b.cfg.MaxActive {
				st.active = true
				leave()
				b.mu.Unlock()
				return b.now().Sub(begin), nil
			}
			victims = b.evictableLocked(taskID)
		}
		b.mu.Unlock()
		evicted := false
		for _, v := range victims {
			if evicted = b.evict(ctx, v); evicted {
				break
			}
		}
		if evicted {
			continue
		}
		select {
		case <-w.wake:
			b.hook("slot-woken", taskID)
		case <-st.cancel:
		case <-time.After(b.queueRetry):
		case <-ctx.Done():
			b.mu.Lock()
			leave()
			b.mu.Unlock()
			return 0, fmt.Errorf("waiting for a sandbox slot: %w", ctx.Err())
		case <-timeout:
			b.mu.Lock()
			leave()
			n := b.activeLocked()
			b.mu.Unlock()
			return 0, fmt.Errorf("%w: %d of %d sandbox slots are in use and none became free within %s (raise ARTEX_KUBE_MAX_ACTIVE or retry later)",
				ErrCapacity, n, b.cfg.MaxActive, b.cfg.QueueTimeout)
		}
	}
}

// evict scales an idle task to zero to make room. It never blocks on the
// victim's lock: a task that is being started or deleted is not a candidate.
func (b *KubernetesBackend) evict(ctx context.Context, victim string) bool {
	b.hook("evict", victim)
	l := b.taskLock(victim)
	if !l.TryLock() {
		return false
	}
	defer l.Unlock()
	b.mu.Lock()
	st := b.scale[victim]
	ok := st != nil && st.active && st.inflight == 0 && !st.starting
	b.mu.Unlock()
	if !ok {
		return false
	}
	if err := b.scaleDown(ctx, victim, st, ScaleReasonEvicted); err != nil {
		log.Printf("[runner] evict task %s: %v", victim, err)
		return false
	}
	return true
}

// scaleDown deletes the task's worker and proxy pods and waits until they are
// gone. The proxy Service (its ClusterIP is in the worker's environment), the
// NetworkPolicies and the workspace stay, so the next exec only recreates the
// pods. The caller holds the task's lock.
func (b *KubernetesBackend) scaleDown(ctx context.Context, taskID string, st *kubeScaleState, reason string) error {
	h := kubeTaskHash(taskID)
	for _, pod := range []string{"artex-w-" + h, "artex-p-" + h} {
		if err := b.deletePodAndWait(ctx, pod); err != nil {
			return err
		}
	}
	b.mu.Lock()
	untracked := b.tasks[taskID] == nil
	b.mu.Unlock()
	if untracked {
		// Pods of a start that never succeeded: the task is forgotten below, so
		// its Service and policies (created before the pods) go too, or nothing
		// could delete them until a runner restart re-adopted the Service.
		for _, obj := range [][2]string{{"services", "artex-p-" + h}, {"networkpolicies", "artex-w-" + h}, {"networkpolicies", "artex-p-" + h}} {
			if err := b.deleteObj(ctx, obj[0], obj[1], nil); err != nil {
				return err
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if kt := b.tasks[taskID]; kt != nil {
		cp := *kt
		cp.workerPod, cp.proxyPod = "", ""
		b.tasks[taskID] = &cp
	} else if st.inflight == 0 && b.scale[taskID] == st {
		// Pods of a start that failed: nothing else is kept for the task.
		delete(b.scale, taskID)
	}
	st.active = false
	b.recordEventLocked(ScaleEvent{Time: b.now().UTC().Format(time.RFC3339Nano), TaskID: taskID, Kind: ScaleKindDown, Reason: reason})
	b.wakeHeadLocked()
	log.Printf("[runner] task %s scaled to zero (%s)", taskID, reason)
	return nil
}

// reapIdle scales to zero every task with no exec in flight whose last activity
// is older than IdleTimeout, and returns how many it scaled down.
func (b *KubernetesBackend) reapIdle(ctx context.Context) int {
	if b.cfg.IdleTimeout <= 0 {
		return 0
	}
	idle := func(st *kubeScaleState) bool {
		return st != nil && st.active && st.inflight == 0 && !st.starting && b.now().Sub(st.lastActive) >= b.cfg.IdleTimeout
	}
	b.mu.Lock()
	var ids []string
	for id, st := range b.scale {
		if idle(st) {
			ids = append(ids, id)
		}
	}
	b.mu.Unlock()
	sort.Strings(ids)
	n := 0
	for _, id := range ids {
		b.hook("reap", id)
		l := b.taskLock(id)
		// Busy lock: the task is being started, evicted or deleted right now.
		if !l.TryLock() {
			continue
		}
		b.mu.Lock()
		st := b.scale[id]
		ok := idle(st)
		b.mu.Unlock()
		if ok {
			if err := b.scaleDown(ctx, id, st, ScaleReasonIdle); err != nil {
				log.Printf("[runner] idle scale-down of task %s: %v", id, err)
			} else {
				n++
			}
		}
		l.Unlock()
	}
	return n
}

// RunScaler runs the idle reaper until ctx is done. It returns at once when
// idle scale-down is disabled.
func (b *KubernetesBackend) RunScaler(ctx context.Context) {
	if b.cfg.IdleTimeout <= 0 {
		return
	}
	every := min(max(b.cfg.IdleTimeout/10, time.Second), 15*time.Second)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			b.reapIdle(rctx)
			cancel()
		}
	}
}

// kubePercentile is the nearest-rank percentile (p in 1..100) of samples.
func kubePercentile(samples []int64, p int) int64 {
	if len(samples) == 0 {
		return 0
	}
	s := append([]int64(nil), samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	rank := (len(s)*p + 99) / 100
	return s[min(max(rank, 1), len(s))-1]
}

// scalingStatusLocked snapshots the scaling configuration, counters and history.
func (b *KubernetesBackend) scalingStatusLocked() *ScalingStatus {
	out := &ScalingStatus{
		Supported:           true,
		IdleTimeoutSeconds:  int64(b.cfg.IdleTimeout / time.Second),
		MaxActive:           b.cfg.MaxActive,
		QueueTimeoutSeconds: int64(b.cfg.QueueTimeout / time.Second),
		Events:              append([]ScaleEvent{}, b.events...),
		Totals:              b.totals,
		Persisted:           b.cfg.StateDir != "",
		// Slots still held by deleted tasks whose pods are going away.
		Active: b.draining,
	}
	for id, st := range b.scale {
		switch b.scaleStateLocked(id, st) {
		case ScaleStateQueued:
			out.Queued++
		case ScaleStateStarting:
			out.Active++
			out.Starting++
		case ScaleStateActive:
			out.Active++
		case ScaleStateZero:
			out.ScaledToZero++
		}
	}
	cs := ColdStartStats{Count: len(b.coldStarts), SamplesMS: append([]int64{}, b.coldStarts...)}
	if cs.Count > 0 {
		cs.LastMS = b.coldStarts[cs.Count-1]
		cs.P50MS = kubePercentile(b.coldStarts, 50)
		cs.P95MS = kubePercentile(b.coldStarts, 95)
	}
	out.ColdStart = cs
	return out
}

func (b *KubernetesBackend) scaleStateLocked(taskID string, st *kubeScaleState) string {
	switch {
	case st == nil:
		return ""
	case st.queued:
		return ScaleStateQueued
	case st.starting:
		return ScaleStateStarting
	case st.active:
		return ScaleStateActive
	case b.tasks[taskID] != nil:
		return ScaleStateZero
	}
	return ""
}

// applyScaleLocked fills the per-task scaling fields of ts.
func (b *KubernetesBackend) applyScaleLocked(ts *TaskStatus, st *kubeScaleState) {
	ts.ScalingState = b.scaleStateLocked(ts.TaskID, st)
	if st == nil {
		return
	}
	ts.InFlight = st.inflight
	ts.LastActivity = st.lastActive.UTC().Format(time.RFC3339)
	if b.cfg.IdleTimeout > 0 && st.active && !st.starting && st.inflight == 0 {
		ts.IdleExpiresAt = st.lastActive.Add(b.cfg.IdleTimeout).UTC().Format(time.RFC3339)
	}
}

var kubeQuantityRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(m|k|M|G|T|Ki|Mi|Gi|Ti)?$`)

// parseKubeQuantity converts the common Kubernetes quantity forms ("250m", "2",
// "512Mi", "1.5Gi") to thousandths of the base unit.
func parseKubeQuantity(s string) (int64, error) {
	m := kubeQuantityRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a resource quantity (examples: 250m, 2, 512Mi, 2Gi)", s)
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, err
	}
	mult := map[string]float64{"": 1, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
		"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40}[m[2]]
	return int64(v*mult*1000 + 0.5), nil
}

// checkKubeRequest validates a resource request and that it does not exceed its
// limit: the API server would otherwise reject every worker pod.
func checkKubeRequest(what, request, limit string) error {
	r, err := parseKubeQuantity(request)
	if err != nil {
		return fmt.Errorf("kubernetes backend: worker %s request: %w", what, err)
	}
	if r <= 0 {
		return fmt.Errorf("kubernetes backend: worker %s request %q must be positive", what, request)
	}
	if l, lerr := parseKubeQuantity(limit); lerr == nil && r > l {
		return fmt.Errorf("kubernetes backend: worker %s request %s exceeds the limit %s", what, request, limit)
	}
	return nil
}
