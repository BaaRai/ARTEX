package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	// StatefulGuardEnv controls whether the per-(task, host) stateful target
	// guard is active ("on" by default; "off"/"false"/"0"/"no" disables it).
	StatefulGuardEnv = "ARTEX_STATEFUL_GUARD"
	// StatefulLeaseTTLEnv sets the heartbeat inactivity TTL in integer seconds
	// before a held mutation lease becomes stale and reclaimable (default 900).
	StatefulLeaseTTLEnv = "ARTEX_STATEFUL_LEASE_TTL_S"
	// DefaultStatefulLeaseTTL is 900s (15m): provides a 300s safety margin over
	// Norma's 600s maximum Bash tool timeout so a single legitimate long tool
	// call cannot lose its lease mid-call while a pathological hang (ignoring
	// context past 900s) still frees the host.
	//
	// Residual risk: if a subprocess ignores cancellation and remains in-flight
	// past the 900s TTL, another intent may take over the lease; any subsequent
	// mutation call from the old holder is rejected once the new holder owns it.
	DefaultStatefulLeaseTTL    = 900 * time.Second
	maxStatefulLeaseTTLSeconds = 86400 // 24h cap to prevent time.Duration overflow

	DefaultLeaseWait     = 120 * time.Second
	MaxLeaseWait         = 300 * time.Second
	leaseSummaryMaxRunes = 160
)

// StatefulGuardEnabled reports whether the stateful target guard is enabled
// (default on; disabled only by ARTEX_STATEFUL_GUARD=off|false|0|no,
// case-insensitive).
func StatefulGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(StatefulGuardEnv))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// StatefulLeaseTTL returns the mutation-lease heartbeat TTL configured via
// ARTEX_STATEFUL_LEASE_TTL_S (integer seconds), defaulting to 900s.
// Zero, negative, non-numeric, or oversized values (>86400s) fall back safely
// to DefaultStatefulLeaseTTL without disabling the guard or overflowing.
func StatefulLeaseTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(StatefulLeaseTTLEnv))
	if raw == "" {
		return DefaultStatefulLeaseTTL
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 || secs > maxStatefulLeaseTTLSeconds {
		return DefaultStatefulLeaseTTL
	}
	return time.Duration(secs) * time.Second
}

// LeaseStatus describes an active (or stale) per-host mutation lease.
type LeaseStatus struct {
	Host                    string    `json:"host"`
	HolderIntentID          int64     `json:"holder_intent_id"`
	HolderIntentSummary     string    `json:"holder_intent_summary,omitempty"`
	AcquiredAt              time.Time `json:"acquired_at"`
	AgeSeconds              int64     `json:"age_seconds"`
	LastHeartbeat           time.Time `json:"last_heartbeat"`
	LastHeartbeatAgeSeconds int64     `json:"last_heartbeat_age_seconds"`
	TTLSeconds              int64     `json:"ttl_seconds"`
	Stale                   bool      `json:"stale"`
}

// WaitLeaseResult is returned by WaitForMutationLease / the wait_for_lease tool.
type WaitLeaseResult struct {
	Acquired                bool   `json:"acquired"`
	Host                    string `json:"host"`
	HolderIntentID          int64  `json:"holder_intent_id"`
	HolderIntentSummary     string `json:"holder_intent_summary,omitempty"`
	WaitedSeconds           int64  `json:"waited_s"`
	LastHeartbeatAgeSeconds int64  `json:"last_heartbeat_age_s"`
	TTLSeconds              int64  `json:"ttl_s"`
	Stale                   bool   `json:"stale"`
}

type mutationLease struct {
	intentID   int64
	summary    string
	acquiredAt time.Time
	lastBeat   time.Time
}

// StatefulTargetGuard enforces two per-(task, host) safety invariants on
// stateful targets, completely independent of the MITM traffic store:
//  1. Pre-mutation baseline gate: any mutating HTTP call is refused until at
//     least one read-only GET/HEAD call to that task+host has completed.
//  2. Mutation lease: only one intent per task may hold the mutation lease for
//     a given host at a time (scoped to the intent run, kept alive by tool
//     heartbeats up to ARTEX_STATEFUL_LEASE_TTL_S); read-only calls remain parallel.
type StatefulTargetGuard struct {
	mu        sync.Mutex
	leases    map[string]mutationLease // taskID+"\x00"+host -> lease entry
	baselines map[string]bool          // taskID+"\x00"+host -> true once read-only GET completed
	now       func() time.Time
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]mutationLease{},
		baselines: map[string]bool{},
		now:       time.Now,
	}
}

// SetClock overrides the clock used for lease timestamps and staleness checks (tests).
func (g *StatefulTargetGuard) SetClock(fn func() time.Time) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	g.now = fn
	g.mu.Unlock()
}

func (g *StatefulTargetGuard) clockNow() time.Time {
	if g.now != nil {
		return g.now().UTC()
	}
	return time.Now().UTC()
}

func (g *StatefulTargetGuard) effectiveTTL() time.Duration {
	return StatefulLeaseTTL()
}

// EffectiveTTL returns the heartbeat TTL currently applied by this guard.
func (g *StatefulTargetGuard) EffectiveTTL() time.Duration {
	if g == nil {
		return StatefulLeaseTTL()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effectiveTTL()
}

type statefulGuardKey struct{}
type statefulActorKey struct{}

// StatefulActor identifies the task and intent executing a tool call.
type StatefulActor struct {
	TaskID        string
	IntentID      int64
	IntentSummary string
}

func WithStatefulGuard(ctx context.Context, g *StatefulTargetGuard) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, statefulGuardKey{}, g)
}

func StatefulGuardFromContext(ctx context.Context) *StatefulTargetGuard {
	g, _ := ctx.Value(statefulGuardKey{}).(*StatefulTargetGuard)
	return g
}

func WithStatefulActor(ctx context.Context, taskID string, intentID int64) context.Context {
	return WithStatefulActorSummary(ctx, taskID, intentID, "")
}

// WithStatefulActorSummary is WithStatefulActor plus the intent's one-line
// summary, which mutation-lease diagnostics show to blocked workers.
func WithStatefulActorSummary(ctx context.Context, taskID string, intentID int64, summary string) context.Context {
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{
		TaskID:        taskID,
		IntentID:      intentID,
		IntentSummary: summary,
	})
}

func StatefulActorFromContext(ctx context.Context) (StatefulActor, bool) {
	a, ok := ctx.Value(statefulActorKey{}).(StatefulActor)
	return a, ok && a.TaskID != ""
}

func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

func canonicalGuardKey(taskID, host string) string {
	return taskID + "\x00" + canonicalHost(host)
}

func nonNegDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

// compactLeaseSummary sanitizes, collapses whitespace, and caps the holder
// summary so lease diagnostics stay one short line and cannot carry platform
// voice or invisible runes into model-facing errors.
func compactLeaseSummary(summary string) string {
	return SanitizeLeaseSummary(summary)
}

func actorIntentSummary(ctx context.Context, taskID string, intentID int64) string {
	if ctx == nil || intentID <= 0 {
		return ""
	}
	actor, ok := StatefulActorFromContext(ctx)
	if !ok || actor.TaskID != taskID || actor.IntentID != intentID {
		return ""
	}
	return compactLeaseSummary(actor.IntentSummary)
}

func buildLeaseStatus(host string, entry mutationLease, now time.Time, ttl time.Duration) LeaseStatus {
	heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
	beatAge := nonNegDuration(now.Sub(entry.lastBeat))
	return LeaseStatus{
		Host:                    canonicalHost(host),
		HolderIntentID:          entry.intentID,
		HolderIntentSummary:     entry.summary,
		AcquiredAt:              entry.acquiredAt.UTC(),
		AgeSeconds:              int64(heldAge / time.Second),
		LastHeartbeat:           entry.lastBeat.UTC(),
		LastHeartbeatAgeSeconds: int64(beatAge / time.Second),
		TTLSeconds:              int64(ttl / time.Second),
		Stale:                   beatAge >= ttl,
	}
}

// RecordBaseline records that a read-only baseline request succeeded for host
// in taskID.
func (g *StatefulTargetGuard) RecordBaseline(taskID, host string) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return
	}
	g.mu.Lock()
	g.baselines[canonicalGuardKey(taskID, host)] = true
	g.mu.Unlock()
}

// HasBaseline reports whether a read-only baseline has been recorded for host
// in taskID.
func (g *StatefulTargetGuard) HasBaseline(taskID, host string) bool {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return false
	}
	g.mu.Lock()
	ok := g.baselines[canonicalGuardKey(taskID, host)]
	g.mu.Unlock()
	return ok
}

// AcquireMutationLease acquires the per-(taskID, host) mutation lease for
// intentID (re-entrant for the same intentID). Returns false and the holding
// intentID if another non-stale intent currently holds the lease.
func (g *StatefulTargetGuard) AcquireMutationLease(taskID, host string, intentID int64) (bool, int64) {
	ok, status := g.AcquireMutationLeaseStatus(taskID, host, intentID)
	return ok, status.HolderIntentID
}

// AcquireMutationLeaseStatus behaves like AcquireMutationLease and also returns
// the full LeaseStatus for diagnostics and conflict reporting.
func (g *StatefulTargetGuard) AcquireMutationLeaseStatus(taskID, host string, intentID int64) (bool, LeaseStatus) {
	return g.acquireMutationLeaseStatusCtx(context.Background(), taskID, host, intentID, "")
}

func (g *StatefulTargetGuard) acquireMutationLeaseStatusCtx(ctx context.Context, taskID, host string, intentID int64, summary string) (bool, LeaseStatus) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, LeaseStatus{}
	}
	summary = compactLeaseSummary(summary)
	chost := canonicalHost(host)
	key := taskID + "\x00" + chost
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()

	if ctx != nil && ctx.Err() != nil {
		if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
			return false, buildLeaseStatus(chost, entry, now, ttl)
		}
		return false, LeaseStatus{
			Host:       chost,
			TTLSeconds: int64(ttl / time.Second),
		}
	}

	if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
		if entry.intentID == intentID {
			entry.lastBeat = now
			if summary != "" {
				entry.summary = summary
			}
			g.leases[key] = entry
			return true, buildLeaseStatus(chost, entry, now, ttl)
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return false, buildLeaseStatus(chost, entry, now, ttl)
		}
		heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
		slog.Warn("[stateful-guard] taking over stale mutation lease",
			"task_id", taskID,
			"host", chost,
			"old_holder_intent_id", entry.intentID,
			"new_holder_intent_id", intentID,
			"held_age_s", int64(heldAge/time.Second),
			"last_heartbeat_age_s", int64(beatAge/time.Second),
			"ttl_s", int64(ttl/time.Second),
		)
	}

	entry := mutationLease{
		intentID:   intentID,
		summary:    summary,
		acquiredAt: now,
		lastBeat:   now,
	}
	g.leases[key] = entry
	return true, buildLeaseStatus(chost, entry, now, ttl)
}

// AcquireMutationLeasesStatus acquires the per-(taskID, host) mutation leases
// for all hosts atomically under a single lock. If any host is held by another
// non-stale intent, no new leases are acquired and the first conflicting host
// and its LeaseStatus are returned. Already-held leases for intentID are left
// intact.
func (g *StatefulTargetGuard) AcquireMutationLeasesStatus(taskID string, hosts []string, intentID int64) (bool, string, LeaseStatus) {
	return g.acquireMutationLeasesStatus(taskID, hosts, intentID, "")
}

func (g *StatefulTargetGuard) acquireMutationLeasesStatus(taskID string, hosts []string, intentID int64, summary string) (bool, string, LeaseStatus) {
	if g == nil || taskID == "" || intentID <= 0 || len(hosts) == 0 {
		return true, "", LeaseStatus{}
	}
	summary = compactLeaseSummary(summary)
	chosts := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		ch := canonicalHost(h)
		if ch == "" || seen[ch] {
			continue
		}
		seen[ch] = true
		chosts = append(chosts, ch)
	}
	if len(chosts) == 0 {
		return true, "", LeaseStatus{}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()

	for _, chost := range chosts {
		key := taskID + "\x00" + chost
		entry, ok := g.leases[key]
		if !ok || entry.intentID == 0 || entry.intentID == intentID {
			continue
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return false, chost, buildLeaseStatus(chost, entry, now, ttl)
		}
	}

	var last LeaseStatus
	for _, chost := range chosts {
		key := taskID + "\x00" + chost
		if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
			if entry.intentID == intentID {
				entry.lastBeat = now
				if summary != "" {
					entry.summary = summary
				}
				g.leases[key] = entry
				last = buildLeaseStatus(chost, entry, now, ttl)
				continue
			}
			heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
			beatAge := nonNegDuration(now.Sub(entry.lastBeat))
			slog.Warn("[stateful-guard] taking over stale mutation lease",
				"task_id", taskID,
				"host", chost,
				"old_holder_intent_id", entry.intentID,
				"new_holder_intent_id", intentID,
				"held_age_s", int64(heldAge/time.Second),
				"last_heartbeat_age_s", int64(beatAge/time.Second),
				"ttl_s", int64(ttl/time.Second),
			)
		}
		entry := mutationLease{
			intentID:   intentID,
			summary:    summary,
			acquiredAt: now,
			lastBeat:   now,
		}
		g.leases[key] = entry
		last = buildLeaseStatus(chost, entry, now, ttl)
	}
	return true, "", last
}

// WaitForMutationLease polls the internal guard (never the network) until the
// lease for (taskID, host) is free/stale/acquired by intentID or maxWait expires.
func (g *StatefulTargetGuard) WaitForMutationLease(ctx context.Context, taskID, host string, intentID int64, maxWait, pollInterval time.Duration) WaitLeaseResult {
	chost := canonicalHost(host)
	if maxWait <= 0 {
		maxWait = DefaultLeaseWait
	}
	if maxWait > MaxLeaseWait {
		maxWait = MaxLeaseWait
	}
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	selfSummary := actorIntentSummary(ctx, taskID, intentID)
	if !StatefulGuardEnabled() || g == nil || taskID == "" || chost == "" {
		ttlS := int64(StatefulLeaseTTL() / time.Second)
		if g != nil {
			ttlS = int64(g.EffectiveTTL() / time.Second)
		}
		return WaitLeaseResult{
			Acquired:            true,
			Host:                chost,
			HolderIntentID:      intentID,
			HolderIntentSummary: selfSummary,
			TTLSeconds:          ttlS,
		}
	}

	startWall := time.Now()
	startClock := g.clockNowSnapshot()
	elapsedSeconds := func() int64 {
		wallS := int64(time.Since(startWall) / time.Second)
		clkS := int64(nonNegDuration(g.clockNowSnapshot().Sub(startClock)) / time.Second)
		if clkS > wallS {
			return clkS
		}
		return wallS
	}

	inspectOnly := func() WaitLeaseResult {
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		if len(sts) == 0 {
			return WaitLeaseResult{
				Acquired:      false,
				Host:          chost,
				WaitedSeconds: elapsedSeconds(),
				TTLSeconds:    ttlS,
			}
		}
		st := sts[0]
		return WaitLeaseResult{
			Acquired:                false,
			Host:                    chost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			WaitedSeconds:           elapsedSeconds(),
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}
	}

	tryOnce := func() (WaitLeaseResult, bool) {
		if intentID > 0 {
			ok, st := g.acquireMutationLeaseStatusCtx(ctx, taskID, chost, intentID, selfSummary)
			return WaitLeaseResult{
				Acquired:                ok,
				Host:                    chost,
				HolderIntentID:          st.HolderIntentID,
				HolderIntentSummary:     st.HolderIntentSummary,
				WaitedSeconds:           elapsedSeconds(),
				LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
				TTLSeconds:              st.TTLSeconds,
				Stale:                   st.Stale,
			}, ok
		}
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		if len(sts) == 0 {
			return WaitLeaseResult{
				Acquired:      true,
				Host:          chost,
				WaitedSeconds: elapsedSeconds(),
				TTLSeconds:    ttlS,
			}, true
		}
		st := sts[0]
		return WaitLeaseResult{
			Acquired:                st.Stale,
			Host:                    chost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			WaitedSeconds:           elapsedSeconds(),
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}, st.Stale
	}

	if ctx.Err() != nil {
		return inspectOnly()
	}

	for {
		res, done := tryOnce()
		if done {
			return res
		}
		rem := maxWait - time.Since(startWall)
		if rem <= 0 {
			return res
		}
		step := pollInterval
		if rem < step {
			step = rem
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return inspectOnly()
		case <-timer.C:
		}
	}
}

func (g *StatefulTargetGuard) clockNowSnapshot() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.clockNow()
}

// Heartbeat refreshes lastBeat on all active mutation leases currently held by
// (taskID, intentID). Does nothing for hosts held by a different intent.
func (g *StatefulTargetGuard) Heartbeat(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	now := g.clockNow()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[k] = entry
		}
	}
	g.mu.Unlock()
}

func activeStatefulActor(ctx context.Context) (*StatefulTargetGuard, StatefulActor, bool) {
	if !StatefulGuardEnabled() {
		return nil, StatefulActor{}, false
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil, StatefulActor{}, false
	}
	return g, actor, true
}

// StartStatefulHeartbeat keeps the actor's mutation leases fresh while a long
// operation is in flight. The returned stop function must be called when the
// operation finishes; it does nothing when the guard or actor is absent.
func StartStatefulHeartbeat(ctx context.Context) func() {
	noop := func() {}
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return noop
	}
	interval := g.EffectiveTTL() / 3
	if interval <= 0 || interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				g.Heartbeat(actor.TaskID, actor.IntentID)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			<-done
		})
	}
}

// TouchStatefulHeartbeat refreshes the lease heartbeat for the actor on ctx if
// both guard and actor are present and the stateful guard is enabled.
func TouchStatefulHeartbeat(ctx context.Context) {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
}

// LeaseStatuses returns sorted lease status entries for taskID (optionally
// filtered to a single canonical host when hostFilter is non-empty).
func (g *StatefulTargetGuard) LeaseStatuses(taskID, hostFilter string) []LeaseStatus {
	if g == nil || taskID == "" {
		return []LeaseStatus{}
	}
	prefix := taskID + "\x00"
	filter := canonicalHost(hostFilter)
	g.mu.Lock()
	now := g.clockNow()
	ttl := g.effectiveTTL()
	out := make([]LeaseStatus, 0, len(g.leases))
	for k, entry := range g.leases {
		if !strings.HasPrefix(k, prefix) || entry.intentID <= 0 {
			continue
		}
		host := strings.TrimPrefix(k, prefix)
		if filter != "" && host != filter {
			continue
		}
		out = append(out, buildLeaseStatus(host, entry, now, ttl))
	}
	g.mu.Unlock()
	slices.SortFunc(out, func(a, b LeaseStatus) int {
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

// ReleaseIntent releases all mutation leases held by (taskID, intentID).
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			delete(g.leases, k)
		}
	}
	g.mu.Unlock()
}

var (
	// Flags are case-sensitive: curl -x is the proxy, -f fails on HTTP errors
	// and -D dumps headers; none of them sends a body. --method is wget's.
	// -X is also matched at the end of a short-option cluster, since curl parses
	// -sSX POST as -s -S -X POST (and -fsSLX DELETE, -sSXPATCH likewise). The
	// letters before the X are the no-argument short-option class the DELETE
	// deny rule uses (db.go curlDeletePattern), so a value-taking option cannot
	// sit mid-cluster: -oX POST is the output file, not a method, and lowercase
	// -x stays the proxy.
	mutatingMethodFlagRe = regexp.MustCompile(`(?:^|\s)(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)|--request|--method)\s*=*\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b`)
	// A method override header changes what the server does with the request, so
	// a GET carrying one is not read-only. methodOverrideMutating below
	// classifies the complete header value: a literal mutating method
	// counts, a literal read-only method (GET, HEAD, OPTIONS) does not,
	// and a value that only exists at run time is unknown, so it counts
	// however the expansion is spelled ($METHOD, $1, $(printf POST),
	// backticks, P"$M").
	// The name may follow an escaped line ending in a printf format
	// (\r\nX-HTTP-Method-Override: POST), where the n of \n is a word
	// character and \b would never match before the name.
	methodOverrideHeaderRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-]|\\[rn])(x-http-method-override|x-method-override|x-http-method)(["']?)\s*:\s*`)
	// A raw request line written into a command, for example through a pipe to
	// nc, openssl s_client or a here-document, is a real request even though no
	// HTTP client program appears in the command.
	mutatingRawRequestLineRe = regexp.MustCompile(`(?i)(?:^|[\s"'])(?:POST|PUT|PATCH|DELETE)\s+[^\s"']+\s+HTTP/[0-9]+\.[0-9]+`)
	// A short flag takes its value attached or separate (-d@body.json, -d'{}').
	// --json, curl -T/--upload-file and wget's --post-data/--post-file (and its
	// --body-data/--body-file synonyms) send a body too. This combined pattern
	// is only for the unparseable-text fallback, where the program is unknown
	// and the guard fails closed; parsed commands use the per-client patterns
	// below, because -d and -F mean something else for several clients:
	// wget -d is debug output and -F forces HTML, HTTPie and xh use -d for
	// download and -F for follow-redirects, and sqlmap -d takes a direct
	// database connection string. None of those sends a request body, so a
	// read-only download must not need the mutation lease.
	mutatingBodyFlagRe     = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file|--body-data|--body-file)(?:[\s=@'"{\\]|$)`)
	mutatingLongBodyFlagRe = regexp.MustCompile(`(?:^|\s)(?:--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file|--body-data|--body-file)(?:[\s=@'"{\\]|$)`)
	mutatingDashDBodyRe    = regexp.MustCompile(`(?:^|\s)-d(?:[\s=@'"{\\]|$)`)
	mutatingDashFBodyRe    = regexp.MustCompile(`(?:^|\s)-F(?:[\s=@'"{\\]|$)`)
	// curl also takes the value fully attached, with no separator at all
	// (-dfoo=1, -Tshell.php, -Ffile=@payload), and bundles no-argument short
	// flags in one word, so the body flag can sit at the end of a cluster
	// (-sd a=1, -sF f=@payload, -sT shell.php, -sda=1). Among curl's short
	// flags only d, F and T send a body, and each is the only flag with that
	// letter. The letters before it are the same no-argument short-option
	// class the clustered -X pattern above uses, so a value-taking option
	// cannot sit mid-cluster: in -sod the d is the output file, and a value
	// that merely contains a d, F or T (-sDheaders.txt) is not a body flag.
	// Only curl parses these as values: wget's -T is a timeout and its -d is
	// debug output, and HTTPie and xh use -d for download and -F for
	// follow-redirects, so this stays scoped to a curl invocation.
	curlShortBodyRe = regexp.MustCompile(`\bcurl(?:ie)?\b[^;&|]*\s-[0-46BGIJLMNORSVZafgijklnpqsv#]*[dFT]`)
	// A urlopen body is not matched here: data= inside the quoted URL is
	// query text, not an argument, and only the argument scan in
	// scriptPositionalMethodMutating tells the two apart.
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["'])`)
	// The option sequence must consume the values of value-taking options
	// (--timeout 5, -a user:pass), or the value is read as the first
	// positional and an explicit method after it is missed. Parsed commands
	// use httpieArgsMutating; this pattern is the shallow-text fallback.
	httpieMutatingRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:https?|xh)\s+(?:--(?:auth|auth-type|aws-auth|bearer|boundary|cert|cert-key|ciphers|connect-timeout|default-scheme|dns-servers|format-options|history-print|interface|max-headers|max-redirects|output|pretty|print|proxy|raw|read-timeout|resolve|response-charset|response-mime|session|session-read-only|ssl|style|timeout|verify)(?:=\S+|\s+\S+)\s+|-[aops](?:\S+|\s+\S+)\s+|--?[\w-]+(?:=\S+)?\s+)*(?:POST|PUT|PATCH|DELETE)\b`)
	scriptURLRe      = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

	androidAMSubcmds = strSet(
		"start", "start-activity", "startservice", "start-service",
		"start-foreground-service", "stopservice", "stop-service",
		"broadcast", "instrument", "force-stop", "kill", "kill-all",
		"make-uid-idle", "monitor", "hang", "restart", "idle-maintenance",
		"screen-compat", "package-importance", "to-uri", "to-intent-uri",
		"to-app-uri", "switch-user", "start-user", "stop-user",
		"get-current-user", "profile", "dumpheap", "set-debug-app",
		"clear-debug-app", "send-trim-memory", "capabilities",
	)
	androidContentSubcmds = strSet(
		"query", "insert", "update", "delete", "call", "read", "write", "gettype",
	)
	adbRemoteHTTPClients = strSet(
		"curl", "wget", "wget2", "http", "https", "xh", "httpie",
		"python", "python2", "python3", "node", "perl", "ruby", "php",
		"nc", "ncat", "socat", "openssl", "fetch", "lwp-request",
	)
	// httpClientProgs are CLI programs whose HTTP method/body flags (-d, -F,
	// --json, --data*, --form*, --upload-file, --post-data, -X POST, etc.)
	// indicate a mutating HTTP request. Non-HTTP CLI utilities (tr, cut,
	// base64, grep, awk, nmap, nuclei, httpx, test/[) use those same flag
	// letters for non-HTTP semantics (delete chars, delimiter, decode, fixed
	// strings, field separator, fast scan, JSON output, directory test).
	httpClientProgs = strSet(
		"curl", "wget", "wget2", "http", "https", "xh", "httpie", "curlie",
		"grpcurl", "hurl", "fetch", "lwp-request",
		"ffuf", "wfuzz", "sqlmap",
	)
	httpieClientProgs = strSet("http", "https", "xh", "httpie")
	// Clients where -d sends a request body. wget, HTTPie, xh and sqlmap are
	// absent on purpose (see the body-flag patterns above); hurl, fetch and
	// lwp-request stay in both sets so unknown flag meanings fail closed.
	dashDBodyClients = strSet(
		"curl", "curlie", "grpcurl", "ffuf", "wfuzz",
		"hurl", "fetch", "lwp-request",
	)
	// Clients where -F sends a multipart form body: only curl and its
	// wrapper. ffuf, wfuzz and grpcurl have no such -F.
	dashFBodyClients = strSet(
		"curl", "curlie",
		"hurl", "fetch", "lwp-request",
	)
	// scriptInterpreterProgs execute inline scripts or heredocs that can issue
	// mutating HTTP calls (requests.post, http.Post, fetch method:POST, etc.).
	scriptInterpreterProgs = strSet(
		"python", "python2", "python3",
		"node", "nodejs", "deno", "bun",
		"perl", "ruby", "php", "go", "pwsh", "powershell",
	)
)

func isScriptInterpreter(prog string) bool {
	if scriptInterpreterProgs[prog] {
		return true
	}
	for _, prefix := range []string{"python", "php", "ruby", "perl"} {
		if strings.HasPrefix(prog, prefix) && len(prog) > len(prefix) {
			c := prog[len(prefix)]
			if c >= '0' && c <= '9' {
				return true
			}
		}
	}
	return false
}

// httpieLongValueOptions are the HTTPie and xh long options that take a
// value, attached (--timeout=5) or as the next argument (--timeout 5). The
// value must be consumed before looking for the method, or it is read as the
// first positional and an explicit method after it is missed.
var httpieLongValueOptions = strSet(
	"auth", "auth-type", "aws-auth", "bearer", "boundary", "cert", "cert-key",
	"ciphers", "connect-timeout", "default-scheme", "dns-servers",
	"format-options", "history-print", "interface", "max-headers",
	"max-redirects", "output", "pretty", "print", "proxy", "raw",
	"read-timeout", "resolve", "response-charset", "response-mime", "session",
	"session-read-only", "ssl", "style", "timeout", "verify",
)

// httpieDataItem reports whether a request item sends a body: name=value
// (string field), name:=value (raw JSON) and field@file (form upload) do;
// name==value (query parameter) and Name:value (header) do not. The first
// unescaped separator decides, so a header or query value that contains an
// equals sign is not a body field.
func httpieDataItem(tok string) bool {
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case ':':
			// name:=value is a raw JSON field; Name:value is a header.
			return i > 0 && i+1 < len(tok) && tok[i+1] == '='
		case '=':
			// name==value is a query parameter; name=value is a body field.
			return i > 0 && (i+1 >= len(tok) || tok[i+1] != '=')
		case '@':
			return i > 0 && i+1 < len(tok)
		}
	}
	return false
}

// httpieWordUnknown reports whether a word's value is only settled
// when it runs, so HTTPie receives something the classifier cannot
// read as fixed text: a parsed expansion, an env -S reference, a
// decoded word carrying a live expansion (a brace-expanded $ITEM
// keeps Literal set, with expands recording the live part), or the
// remainder of a truncated brace expansion. A quoted spelling
// ('$ITEM') carries none of these and stays literal.
func httpieWordUnknown(w callWord) bool {
	return !w.Literal || w.envExpands || w.expands || w.braceTruncated
}

// httpieLocalOnly reports whether an HTTPie invocation only builds
// its request locally, reading the argv after brace expansion so a
// group that builds --offline ({--offline,q==1}) counts the same as
// the plain flag.
func httpieLocalOnly(prog string, rest []callWord) bool {
	if expanded, changed := expandBraceCallWords(rest); changed {
		rest = expanded
	}
	mutating, localOnly := httpieArgsMutating(prog, rest)
	return localOnly && !mutating
}

// httpieArgsMutating reports whether an HTTPie or xh invocation sends a
// mutating request. The syntax is http [options] [METHOD] URL [items]: an
// explicit mutating method mutates, and so do body items or --raw when the
// method is omitted, because HTTPie and xh then infer POST. An explicit
// read-only method stays read-only even with body items, and plain
// downloads, query items and headers stay read-only. The local-only modes
// (--offline, and xh --curl and --curl-long, which print the curl
// command instead of sending) never infer a POST from body items; an
// explicit method keeps its result. The resets differ by client: xh
// applies --no-offline, --no-curl and --no-curl-long in token order,
// while HTTPie applies --no-offline after parsing all arguments, so
// the reset wins there even when --offline comes later. The second
// result reports a local-only mode, so the caller can skip the shallow
// body-flag patterns (--form, --json) for it as well. A truncated
// brace expansion marker stands for every omitted word, not one: an
// option that consumes it as its value still leaves the words after
// that value unenumerated, and a local-only mode is only proven when
// the omitted suffix cannot hold a reset option. After -- the omitted
// words are items and cannot reset anything; for xh a reset before a
// later --offline does not cancel it either, while HTTPie applies
// --no-offline wherever it sits.
func httpieArgsMutating(prog string, rest []callWord) (mutating bool, localOnlyMode bool) {
	var positionals []callWord
	hasBody := false
	offline := false
	noOffline := false
	curlMode := false
	curlLongMode := false
	offlineAt, curlAt, curlLongAt := -1, -1, -1
	var markerAt []int
	markerConsumed := false
	isXH := prog == "xh"
	localOnly := func() bool {
		return (offline && (isXH || !noOffline)) || curlMode || curlLongMode
	}
	provenLocalOnly := func() bool {
		markerAfter := func(at int) bool {
			for _, m := range markerAt {
				if m > at {
					return true
				}
			}
			return false
		}
		if offline {
			if isXH {
				if !markerAfter(offlineAt) {
					return true
				}
			} else if !noOffline && len(markerAt) == 0 {
				return true
			}
		}
		if curlMode && !markerAfter(curlAt) {
			return true
		}
		return curlLongMode && !markerAfter(curlLongAt)
	}
	endOfOptions := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if w.braceTruncated && !endOfOptions {
			markerAt = append(markerAt, i)
		}
		if endOfOptions || httpieWordUnknown(w) {
			// A word built at run time still occupies a positional slot, so
			// a literal item after it is not read as the method or URL.
			positionals = append(positionals, w)
			continue
		}
		tok := w.Value
		switch {
		case tok == "--":
			endOfOptions = true
		case strings.HasPrefix(tok, "--"):
			name, _, hasValue := strings.Cut(tok[2:], "=")
			if name == "raw" {
				hasBody = true
			}
			switch name {
			case "offline":
				offline = true
				offlineAt = i
			case "no-offline":
				offline = false
				noOffline = true
			case "curl":
				curlMode = true
				curlAt = i
			case "no-curl":
				curlMode = false
			case "curl-long":
				curlLongMode = true
				curlLongAt = i
			case "no-curl-long":
				curlLongMode = false
			}
			if httpieLongValueOptions[name] && !hasValue && i+1 < len(rest) {
				if rest[i+1].braceTruncated {
					markerAt = append(markerAt, i+1)
					markerConsumed = true
				}
				i++
			}
		case len(tok) > 1 && tok[0] == '-':
			// Short-option cluster. The value-taking letters (auth, output,
			// print, style) end the cluster: the rest of the token is the
			// value, or the next argument is when the letter comes last.
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte("aops", tok[j]) < 0 {
					continue
				}
				if j == len(tok)-1 && i+1 < len(rest) {
					if rest[i+1].braceTruncated {
						markerAt = append(markerAt, i+1)
						markerConsumed = true
					}
					i++
				}
				break
			}
		default:
			positionals = append(positionals, w)
		}
	}

	if len(positionals) >= 2 && httpieWordUnknown(positionals[0]) && httpieURLLike(positionals[1]) {
		// The URL comes second, so the expanded word before it is the
		// method, and it may be a mutating one.
		return !provenLocalOnly(), provenLocalOnly()
	}

	items := positionals
	if len(positionals) >= 2 && !httpieWordUnknown(positionals[0]) {
		if isMutatingHTTPMethod(positionals[0].Value) {
			return true, provenLocalOnly()
		}
		switch strings.ToUpper(strings.TrimSpace(positionals[0].Value)) {
		case "GET", "HEAD", "OPTIONS", "TRACE":
			return false, provenLocalOnly()
		}
		if httpieMethodLike(positionals[0].Value) {
			// A custom explicit method: the URL follows it, then the items.
			// Body items with a custom method still send a body.
			items = positionals[2:]
		} else {
			// The first positional is the URL; the rest are request items.
			items = positionals[1:]
		}
	} else if len(positionals) >= 1 {
		items = positionals[1:]
	}
	if provenLocalOnly() {
		return false, true
	}
	if markerConsumed || localOnly() {
		// The marker was consumed as one option value, so the
		// omitted words after that value may hold a body item,
		// or the local-only mode above is unproven because the
		// omitted suffix may reset it and then send a body.
		return true, false
	}
	if hasBody {
		return true, false
	}
	for _, item := range items {
		if !httpieWordUnknown(item) {
			if httpieDataItem(item.Value) {
				return true, false
			}
			continue
		}
		// An item built at run time (name=$VALUE, $ITEM) has no literal
		// value to classify, but HTTPie still receives whatever it
		// expands to. Fail closed unless the literal prefix already
		// fixes it as a query parameter or a header.
		if !httpieExpandedItemClearlyNonBody(item) {
			return true, false
		}
	}
	return false, false
}

// httpieExpandedItemClearlyNonBody reports whether a request item that
// contains a run-time expansion is already fixed as a query parameter
// (name==value) or a header (Name:value) by the literal text before the
// expansion. Anything else may expand into a body item: name=$VALUE and
// name:=$VALUE are body fields, and a separator that only appears inside
// the expansion (or right after it, as in Name:$VALUE expanding to
// Name:=value) cannot be ruled out. The word is rendered with shell
// quotes removed, because the shell removes them before HTTPie sees the
// item: count:"$VALUE" is count:$VALUE and can still expand to the raw
// JSON body item count:=3, while Authorization:"Bearer $TOKEN" keeps
// its fixed header prefix. An unquoted expansion word-splits, so
// Authorization:Bearer$TOKEN with a space in the token adds a
// further item the header prefix does not fix, and that item can be
// a body field: no prefix exempts a splitting word. A quoted $@
// or ${a[@]} splits the same way, one word per positional
// parameter or element. A quoted scalar expansion and a quoted $*
// stay one word behind their prefix, and a glob match keeps the
// prefix too, so both stay exempt.
func httpieExpandedItemClearlyNonBody(item callWord) bool {
	if item.splits || (item.word != nil && syntaxWordSplits(item.word.Parts)) {
		return false
	}
	if item.braceTruncated {
		// The remainder of a truncated brace expansion may
		// hold a body item; no prefix fixes its kind.
		return false
	}
	tok := item.Value
	if !item.envExpands && !item.expands {
		if item.word == nil {
			return false
		}
		tok = renderWordUnquotedShallow(item.word)
	}
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case '$', '`', '*', '?', '[', '{':
			// The expansion starts before any separator fixed the kind.
			return false
		case ':':
			// Name:value is a header only when a literal character other
			// than "=" follows; name:=value is a raw JSON body field.
			return i > 0 && i+1 < len(tok) && tok[i+1] != '=' &&
				!strings.ContainsRune("$`*?[{", rune(tok[i+1]))
		case '=':
			// name==value is a query parameter; name=value is a body field.
			return i > 0 && i+1 < len(tok) && tok[i+1] == '='
		case '@':
			return false
		}
	}
	return false
}

// httpieURLLike reports whether the word after an expanded first positional
// reads as the URL rather than as a request item. An item is a name followed by
// a separator, so a word with no separator, or with a slash before it, is a URL.
// A query parameter is the exception: its name may hold a slash (filter/name==1).
func httpieURLLike(w callWord) bool {
	tok := w.Value
	if !w.Literal && w.word != nil {
		tok = renderWordUnquotedShallow(w.word)
	}
	i := strings.IndexAny(tok, ":=@")
	if i >= 0 && strings.HasPrefix(tok[i:], "==") && !strings.Contains(tok[:i], "?") {
		return false
	}
	if i < 0 || strings.Contains(tok[:i], "/") {
		return true
	}
	if tok[i] != ':' {
		return false
	}
	name, value := tok[:i], tok[i+1:]
	if name == "" || strings.HasPrefix(value, "//") {
		return true // :8080/path is HTTPie's shorthand for localhost
	}
	port, _, _ := strings.Cut(value, "/")
	return isAllDigits(port) && (name == "localhost" || strings.Contains(name, "."))
}

// httpieMethodLike reports whether a positional reads as an explicit HTTP
// method token (uppercase letters and hyphens), as HTTPie parses it, rather
// than as a URL.
func httpieMethodLike(tok string) bool {
	if len(tok) < 2 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if (tok[i] < 'A' || tok[i] > 'Z') && tok[i] != '-' {
			return false
		}
	}
	return true
}

// sqlmapDirectMode reports whether a sqlmap invocation connects directly to
// a database (-d connection string) with no HTTP target option, so it sends
// no HTTP request at all. Such a run must not need the mutation lease, and
// its completion is not evidence of an HTTP GET baseline for the database
// host.
func sqlmapDirectMode(rest []callWord) bool {
	direct := false
	for _, w := range rest {
		if !w.Literal {
			continue
		}
		tok := w.Value
		switch {
		case tok == "-d" || (strings.HasPrefix(tok, "-d") && !strings.HasPrefix(tok, "--")):
			direct = true
		case tok == "-u" || tok == "-r" || tok == "-m" || tok == "-l" ||
			tok == "-g" || tok == "-c" ||
			strings.HasPrefix(tok, "--url") || strings.HasPrefix(tok, "--request-file") ||
			strings.HasPrefix(tok, "--bulk-file") || strings.HasPrefix(tok, "--log-file") ||
			strings.HasPrefix(tok, "--google-dork") || strings.HasPrefix(tok, "--config-file"):
			return false
		}
	}
	return direct
}

// shellAssignNameRe matches the variable name at the start of an
// assignment word: DB=value, DB+=value, or a bare DB (export DB).
var shellAssignNameRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\+?=|$)`)

// hostTextSegment is one piece of rendered shell text that may be scanned
// for HTTP hosts when part of a command is skipped as non-HTTP. A segment
// with assignVar set is a single assignment (one of several in a compound
// assignment statement, one argument of export, or one loop item), so it
// can be filtered on its own when its value feeds only a skipped
// invocation such as a sqlmap direct connection or a local-only HTTPie
// request. pos orders statements and loop word lists as they appear.
type hostTextSegment struct {
	text      string
	assignVar string
	pos       int
	// plainAssign marks a plain NAME=value assignment (not append,
	// not a bare export name, not a prefix assignment or positional
	// argument supplied to a nested shell), and unconditional marks
	// one that runs on every path through the command. A read after
	// such an assignment reads this value, not a parent shell value.
	plainAssign   bool
	unconditional bool
	// overwrites marks an assignment that definitely replaces the
	// previous value for every later read: a plain unconditional
	// assignment, or a loop item from a guaranteed non-empty list
	// in a loop that itself runs unconditionally (the body reads
	// the item and the last item persists after the loop). A
	// temporary or conditional assignment does not overwrite, so
	// the parent value stays live past it.
	overwrites bool
	// temporary marks a value supplied to one statement only (a
	// prefix assignment, an env wrapper assignment, or a nested
	// shell positional argument). Only reads by that statement can
	// keep it alive; a later read of the same name reads the
	// parent value.
	temporary bool
}

// shellVarUse is one read of a shell variable. skipped marks a read by a
// skipped non-HTTP invocation. segment is the index of the assignment
// segment whose value reads the variable (DB2=$DB), or -1 for a read by
// an ordinary statement: such a read only counts as non-HTTP when the
// assignment it feeds is itself filtered out.
type shellVarUse struct {
	name    string
	pos     int
	skipped bool
	segment int
	// local marks a read of a value supplied by the same statement
	// (a nested shell positional parameter or prefix assignment), so
	// it is not a read of a parent shell variable of the same name.
	local bool
	// external marks a read, through a printed file, of a value
	// supplied from outside the shell at parentDepth: the file
	// retains the value it was written with, so the use does not
	// keep alive an assignment of the same name made after the
	// write in this shell.
	external    bool
	parentDepth int
	// resolved marks an external use whose producing assignment
	// was captured into the printed record, so no caller
	// assignment is charged for it.
	resolved bool
}

// collectParamRefs returns the shell variables expanded in the given
// words, including positional parameters ($1, $@, $*, $#), so a nested
// shell payload reports how it reads the arguments supplied to it.
// Reading the AST keeps single-quoted text and script payloads from
// counting as variable reads.
func collectParamRefs(words ...*syntax.Word) []string {
	var refs []string
	for _, w := range words {
		if w == nil {
			continue
		}
		syntax.Walk(w, func(n syntax.Node) bool {
			if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil {
				name := p.Param.Value
				if name != "" && (name[0] == '_' ||
					(name[0] >= 'A' && name[0] <= 'Z') ||
					(name[0] >= 'a' && name[0] <= 'z') ||
					(name[0] >= '0' && name[0] <= '9') ||
					name == "@" || name == "*" || name == "#") {
					refs = append(refs, name)
				}
			}
			return true
		})
	}
	return refs
}

// envParamRe matches a ${NAME} reference, the only form env -S expands.
var envParamRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// envParamRefs returns the variables env -S expands in the given words. Those
// words come from its string, so there is no parsed word to read them from.
func envParamRefs(words ...callWord) []string {
	var refs []string
	for _, w := range words {
		if !w.envExpands {
			continue
		}
		for _, m := range envParamRe.FindAllStringSubmatch(w.Value, -1) {
			refs = append(refs, m[1])
		}
	}
	return refs
}

// isPositionalName reports whether a parameter name is a positional
// parameter of the current shell: $0, $1, ..., $@, $*, or $#.
func isPositionalName(name string) bool {
	if name == "@" || name == "*" || name == "#" {
		return true
	}
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// wordGuaranteesField reports whether a loop item word always
// expands to at least one field, so the loop body runs and the loop
// variable is assigned. A literal or quoted part guarantees a field,
// as does a quoted expansion other than "$@", which expands to
// nothing when there are no positional parameters. A bare unquoted
// expansion or command substitution may expand to nothing.
func wordGuaranteesField(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if p.Value != "" {
				return true
			}
		case *syntax.SglQuoted:
			return true
		case *syntax.DblQuoted:
			guaranteed := true
			for _, qp := range p.Parts {
				if param, ok := qp.(*syntax.ParamExp); ok && param.Param != nil &&
					param.Param.Value == "@" {
					guaranteed = false
				}
				if lit, ok := qp.(*syntax.Lit); ok && lit.Value != "" {
					return true
				}
			}
			if guaranteed {
				return true
			}
		case *syntax.ArithmExp:
			return true
		}
	}
	return false
}

// assignValueWords returns the words an assignment value is built from.
func assignValueWords(a *syntax.Assign) []*syntax.Word {
	if a == nil {
		return nil
	}
	if a.Value != nil {
		return []*syntax.Word{a.Value}
	}
	if a.Array != nil {
		var words []*syntax.Word
		for _, elem := range a.Array.Elems {
			if elem != nil && elem.Value != nil {
				words = append(words, elem.Value)
			}
		}
		return words
	}
	return nil
}

// redirInlineWord returns the inline input word carried by a heredoc (<<EOF)
// or here-string (<<< word) redirection, or nil for file/fd redirections.
func redirInlineWord(r *syntax.Redirect) *syntax.Word {
	if r == nil {
		return nil
	}
	if r.Hdoc != nil {
		return r.Hdoc
	}
	if r.Op == syntax.WordHdoc && r.Word != nil {
		return r.Word
	}
	return nil
}

// callParamRefs returns the variables a statement expands, including
// prefix assignment values, heredocs, and here-strings.
func callParamRefs(call *syntax.CallExpr, stmt *syntax.Stmt) []string {
	var words []*syntax.Word
	for _, a := range call.Assigns {
		words = append(words, assignValueWords(a)...)
	}
	words = append(words, call.Args...)
	if stmt != nil {
		for _, r := range stmt.Redirs {
			if w := redirInlineWord(r); w != nil {
				words = append(words, w)
			}
			if r.Op == syntax.WordHdoc && r.Word != nil {
				// A here-string is stdin text, like a
				// heredoc body: a variable it expands is
				// read by the statement.
				words = append(words, r.Word)
			}
		}
	}
	return collectParamRefs(words...)
}

// renderAssignSegment renders one assignment for host scanning.
func renderAssignSegment(a *syntax.Assign) string {
	if a == nil || a.Name == nil {
		return ""
	}
	if a.Naked {
		return a.Name.Value
	}
	op := "="
	if a.Append {
		op = "+="
	}
	if a.Array != nil {
		var parts []string
		for _, elem := range a.Array.Elems {
			if elem != nil && elem.Value != nil {
				parts = append(parts, renderWordShallow(elem.Value))
			}
		}
		return a.Name.Value + op + "(" + strings.Join(parts, " ") + ")"
	}
	return a.Name.Value + op + renderWordShallow(a.Value)
}

// isAssignmentBuiltin reports whether a command only assigns variables:
// export, readonly, declare, local, or typeset.
func isAssignmentBuiltin(words []callWord) bool {
	if len(words) == 0 || !words[0].Literal {
		return false
	}
	switch path.Base(words[0].Value) {
	case "export", "readonly", "declare", "local", "typeset":
		return true
	}
	return false
}

// droppedHostSegments marks assignment segments whose value is read only
// by skipped non-HTTP invocations before the variable is assigned again.
// The check is per assignment and use-sensitive: in
// DB=mysql://... URL=https://... only the DB segment drops, a reused
// name keeps the value that fed an HTTP command, and a value read by
// both sqlmap and curl is preserved. Reads through another assignment
// (DB2=$DB) follow that assignment, so chains drop together. Only an
// assignment that definitely overwrites ends a value's lifetime: a
// temporary prefix assignment (URL=preview bash -c '...') or a
// conditional one (if false; then URL=alternate; fi) leaves the parent
// value live for later reads, while a temporary value itself is read
// only by its own statement.
func droppedHostSegments(segments []hostTextSegment, uses []shellVarUse) []bool {
	dropped := make([]bool, len(segments))
	for changed := true; changed; {
		changed = false
		for i, seg := range segments {
			if dropped[i] || seg.assignVar == "" {
				continue
			}
			// The value lives until the next assignment to the same
			// variable in a later statement or loop that definitely
			// overwrites it. A temporary or conditional assignment
			// does not end the lifetime, so a later read can still
			// reach this value and counts for both segments, which
			// over-collects in the safe direction. Assignments in
			// the same statement (including loop items, which are
			// alternatives for one assignment) share its pos.
			next := -1
			for j := i + 1; j < len(segments); j++ {
				if segments[j].assignVar == seg.assignVar && segments[j].pos > seg.pos &&
					segments[j].overwrites {
					next = j
					break
				}
			}
			skippedUse := false
			otherUse := false
			for _, use := range uses {
				if use.name != seg.assignVar {
					continue
				}
				if use.segment >= 0 {
					// A read in an assignment value reads the
					// value live at that point: after this
					// segment, up to and including the next
					// assignment statement, whose right-hand
					// sides still see the old value. A read in
					// this segment itself (X=$X, X+=...) reads
					// the previous value, not this one. A
					// temporary value is only read by an
					// assignment in its own statement.
					if use.segment <= i || (next >= 0 && use.segment > next) ||
						(seg.temporary && segments[use.segment].pos > seg.pos) {
						continue
					}
					if dropped[use.segment] {
						skippedUse = true
					} else {
						otherUse = true
					}
					continue
				}
				// A use in the same statement as the segment
				// counts when the segment is a value supplied
				// to that statement (a nested shell positional
				// argument or prefix assignment read by the
				// payload). Assignment statements record
				// their own value reads as segment uses above,
				// so no same-statement read of an old value
				// reaches this branch. A temporary value ends
				// with its statement, so a later read of the
				// same name reads the parent value instead.
				if use.pos < seg.pos || (next >= 0 && use.pos >= segments[next].pos) ||
					(seg.temporary && use.pos > seg.pos) {
					continue
				}
				if use.skipped || use.external {
					// An external use reads a printed
					// file's earlier value, not this
					// assignment, so it does not keep
					// the segment alive either.
					skippedUse = true
				} else {
					otherUse = true
				}
			}
			if skippedUse && !otherUse {
				dropped[i] = true
				changed = true
			}
		}
	}
	return dropped
}

// shellUseSummary splits variable reads into those only a skipped
// invocation makes and those any other statement makes, so a nested
// sh -c or eval payload can report how it reads outer variables. A
// read that follows an unconditional plain assignment in this shell
// reads the assigned value, not the outer one, so it is not reported;
// reads before such an assignment, and reads reachable on a path
// without one (the assignment is conditional), still are. An
// external printed-file read whose value came from outside an
// ancestor shell is reported separately with that depth, so the
// ancestor does not keep alive an assignment made after the write;
// one whose value may come from the immediate caller is an ordinary
// read of the caller's variable.
func shellUseSummary(segments []hostTextSegment, uses []shellVarUse, dropped []bool, depth int) (skippedOnly, other map[string]bool, externalOther map[string]int) {
	skipped := map[string]bool{}
	other = map[string]bool{}
	externalOther = map[string]int{}
	for _, use := range uses {
		if use.external {
			if use.resolved {
				continue
			}
			if use.parentDepth < depth {
				if prev, ok := externalOther[use.name]; !ok || use.parentDepth < prev {
					externalOther[use.name] = use.parentDepth
				}
			} else {
				other[use.name] = true
			}
			continue
		}
		if use.local {
			continue
		}
		shadowed := false
		for _, seg := range segments {
			if seg.assignVar == use.name && seg.plainAssign &&
				seg.unconditional && seg.pos < use.pos {
				shadowed = true
				break
			}
		}
		if shadowed {
			continue
		}
		if use.segment >= 0 {
			if dropped[use.segment] {
				skipped[use.name] = true
			} else {
				other[use.name] = true
			}
		} else if use.skipped {
			skipped[use.name] = true
		} else {
			other[use.name] = true
		}
	}
	skippedOnly = map[string]bool{}
	for name := range skipped {
		if !other[name] {
			if _, external := externalOther[name]; !external {
				skippedOnly[name] = true
			}
		}
	}
	return skippedOnly, other, externalOther
}

// commandMatchesMutatingHTTP evaluates whether one parsed shell simple command
// (after unwrapping wrappers such as env/timeout/sudo/xargs/exec/busybox) issues
// a mutating HTTP request. Method/body CLI flags are only applied to HTTP client
// programs; script interpreters are checked for mutating HTTP API calls and
// embedded HTTP client invocations inside script payload arguments only.
func commandMatchesMutatingHTTP(prog string, rest []callWord, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	return commandMatchesMutatingHTTPTexts(prog, rest, shallow, shallow, shallow, stmt, depth, budget)
}

// commandMatchesMutatingHTTPTexts is commandMatchesMutatingHTTP with
// the three texts its checks read kept apart. shallow is the effective
// command text for the script and exec-wrapper branches. flagText is
// built from the unwrapped client's own words, so a wrapper option
// value that merely looks like a client flag (the loader's
// --argv0 --data=foo) is not read as one. rawText is the whole
// statement, which the method-override and raw-request-line checks
// still read: neither is a client flag, and both mutate whatever
// program carries them.
func commandMatchesMutatingHTTPTexts(prog string, rest []callWord, shallow, flagText, rawText string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	p := strings.ToLower(strings.TrimSpace(prog))
	if p == "" {
		return textMatchesMutatingHTTP(shallow)
	}
	// A method override header or a raw request line mutates whatever program
	// carries it: neither is a client flag, so the per-program checks below
	// would read the command as read-only. The override check reads a
	// rendering that keeps command substitutions as an unknown-value
	// placeholder: the shallow rendering removes them, which would
	// leave an empty, read-only-looking override value behind.
	overrideText := rawText
	if stmt != nil {
		overrideText = renderStmtSubst(stmt, substPlaceholder)
	}
	if methodOverrideMutating(overrideText) || mutatingRawRequestLineRe.MatchString(rawText) {
		return true
	}
	// libwww-perl's POST/PUT/DELETE programs send a mutating method by name, and
	// lwp-request takes it from -m/--method.
	if mutatingPerlLWP(p, rest) {
		return true
	}
	if httpClientProgs[p] {
		// A brace group builds its words before the client runs:
		// {-d,x=1} arrives as -d and x=1, {{a},-d=1} as {a} and
		// -d=1. Expand it in the argv the checks read, and in a
		// rendering of that argv for the flag patterns, so each
		// expanded word is seen as the word it is. A group bash
		// does not expand ({a},-d=1, {}) stays one literal word.
		if expanded, changed := expandBraceCallWords(rest); changed {
			rest = expanded
			flagText += "\n" + renderReadingText(p, rest)
		}
		if httpieClientProgs[p] {
			if mutating, localOnly := httpieArgsMutating(p, rest); mutating {
				return true
			} else if localOnly {
				// Local-only modes send nothing, so the shallow
				// body-flag patterns below must not infer a POST
				// either. An explicit mutating method already
				// returned true above.
				return false
			}
		}
		// A truncated brace expansion leaves the rest of the argv
		// unenumerated: the retained prefix is not a complete
		// read-only argv, because the remainder may hold the body
		// flag or body item.
		if braceTruncatedMutating(p, rest) {
			return true
		}
		if mutatingMethodFlagRe.MatchString(flagText) ||
			mutatingLongBodyFlagRe.MatchString(flagText) ||
			httpieMutatingRe.MatchString(flagText) {
			return true
		}
		if dashDBodyClients[p] && mutatingDashDBodyRe.MatchString(flagText) {
			return true
		}
		if dashFBodyClients[p] && mutatingDashFBodyRe.MatchString(flagText) {
			return true
		}
		// Attached values (-dfoo=1) and clustered body flags (-sd) are curl
		// syntax; only apply them when the parsed program is curl or its
		// wrapper, not when the word curl merely appears in another
		// client's arguments.
		if (p == "curl" || p == "curlie") && curlShortBodyRe.MatchString(flagText) {
			return true
		}
		// A config file, an abbreviated long option and a curl --expand-
		// form send the same mutating request under spellings the literal
		// patterns above do not match.
		if configFileOrAbbreviatedOptionMutating(p, rest) {
			return true
		}
		// An attached body value the shallow text quotes as one word
		// (-d'a b', --data='a b') or expands (-d"$BODY") hides the
		// option from the patterns above, which need whitespace
		// before it. The argv still spells the option out.
		if argvBodyOptionMutating(p, rest) {
			return true
		}
		return false
	}
	if isScriptInterpreter(p) {
		for _, payload := range extractScriptPayloads(p, rest, stmt) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, depth, budget) {
				return true
			}
		}
		return false
	}
	// find's -exec and GNU parallel's command list keep their child as a
	// separate argv, which the shell parser never descends into. A substitution
	// keeps its place there, so `parallel -P $(nproc) curl` still has an operand
	// between -P and curl.
	if stmt != nil {
		if _, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			shallow = renderStmtSubst(stmt, substPlaceholder)
		}
	}
	return mutatingThroughExecWrapper(shallow, budget)
}

// readingMutatesHTTP reports whether one reading of a statement behind a wrapper
// sends a mutating request, itself or through adb shell, sh -c or eval. A
// converted reading is judged by its own command text, not the wrapper
// statement, so a printed request in another reading cannot charge it.
func readingMutatesHTTP(r wrappedCommand, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	_, mutating := readingHTTPAction(r, shallow, stmt, depth, budget)
	return mutating
}

// readingHTTPAction is readingMutatesHTTP with the destinations the
// reading itself decodes: a secondary launcher reading (a chained
// send-keys whose hexadecimal bytes spell the request) names its host
// nowhere in the statement text, so returning only the verdict would
// leave the mutation with no host to baseline. Hosts the statement
// text already names are collected from its segment as before.
func readingHTTPAction(r wrappedCommand, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool) {
	rawText := shallow
	if r.text != "" {
		// A wrapper or launcher supplied this command: its own
		// option values in the statement text are not the
		// child's flags, so the flag checks read the rendered
		// reading. The override and raw-request checks keep
		// the whole statement. A command-text reading is
		// judged in its own context instead: the statement is
		// not its syntax, so it supplies neither.
		shallow = r.text
		if r.commandText {
			rawText, stmt = r.text, nil
		}
	}
	if r.prog == "adb" {
		isShell, remote := adbShellRemoteWords(r.rest)
		if !isShell {
			return nil, false
		}
		hosts, mutating, _ := adbShellHTTPAction(remote, depth+1, budget)
		return hosts, mutating
	}
	payload, payloadIdx, ok := extractShellDashCParts(r.prog, r.rest)
	if ok && r.runnerShell {
		// Only the effective runner payload counts, with the shell
		// arguments it references: an overridden command option in
		// the original words is not part of this reading.
		payload = shellPayloadWithArgs(payload, r.rest[payloadIdx+1:])
	}
	if !ok {
		payload, ok = extractEvalPayload(r.prog, r.rest)
	}
	if ok {
		payloadDepth := depth + 1
		if r.runnerShell {
			payloadDepth = depth
			done, entered := budget.enter()
			if !entered {
				// The runner nesting bound is reached, so the
				// payload stays unclassified. That is not a
				// read-only verdict: a text pattern miss
				// would miss an HTTPie body item, so the
				// reading counts as a possible mutation.
				return nil, true
			}
			defer done()
		}
		if subHosts, subMut, subSkipped, parsed, incomplete, _, _, _ := classifyShellCommandWithBudget(payload, payloadDepth, budget); parsed {
			hosts = append(hosts, subHosts...)
			if r.runnerShell && !subSkipped {
				// As for the first reading, a runner
				// payload is decoded text the statement
				// may not spell out, so its destinations
				// come from the payload itself. A skipped
				// invocation keeps the filtered child
				// list as the verdict.
				extractHostsFromText(payload, func(h string) {
					hosts = append(hosts, h)
				})
			}
			return hosts, subMut || incomplete
		}
		if textMatchesMutatingHTTP(payload) {
			extractHostsFromText(payload, func(h string) {
				hosts = append(hosts, h)
			})
			return hosts, true
		}
		// A nonempty payload that did not classify is not a
		// read-only verdict either: the text patterns miss an
		// implicit HTTPie body item.
		return nil, strings.TrimSpace(payload) != ""
	}
	if prog := strings.ToLower(wrapperProgramBase(r.prog)); prog == "find" || prog == "parallel" {
		// The exec child may itself be a launcher whose decoded
		// destination appears in neither the statement nor this
		// reading's rendered text as a URL.
		hosts, mutating, _ := execWrapperHTTPAction(shallow, budget)
		return hosts, mutating
	}
	return nil, commandMatchesMutatingHTTPTexts(r.prog, r.rest, shallow, shallow, rawText, stmt, depth, budget)
}

// argvBodyOptionMutating reports whether the argv of an HTTP client
// carries a body option the shallow-text patterns cannot see: an
// attached value with a space (-d'a b', --data='a b') is quoted as one
// word in a launcher reading's rendered text, and an attached
// expansion (-d"$BODY") renders as its fixed prefix only. The scan
// reads option positions with the same arity tables the config-file
// scanner uses, so a value that merely looks like a body option
// (curl -H '-da b') is not read as one, and an option after -- is an
// operand. prog is already lower-cased.
func argvBodyOptionMutating(prog string, rest []callWord) bool {
	switch prog {
	case "curl", "curlie":
		return tableBodyOptionMutating(curlOptions, "dFT", rest)
	case "wget", "wget2":
		return tableBodyOptionMutating(wgetOptions, "", rest)
	}
	if httpieClientProgs[prog] || prog == "sqlmap" {
		// HTTPie reads its own argv in httpieArgsMutating, and
		// sqlmap -d is a database connection, not a body.
		return false
	}
	// The remaining clients have no option table here. The next word
	// is skipped only after an option known to take a value for this
	// client, so a header value in the separate form (-H '-da b',
	// --header '-da b', -header '-da b') stays a value, while a
	// boolean flag before the body option (grpcurl -v -d'a b',
	// ffuf -s, wfuzz -c, --plaintext) does not hide it. An unknown
	// option does not skip either: its value may be misread as a body
	// option, which fails closed, where skipping could hide a real
	// body behind a boolean flag.
	for i := 0; i < len(rest); i++ {
		tok := wordPrefix(rest[i])
		if rest[i].Literal && tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			name, _, hasVal := strings.Cut(tok[2:], "=")
			if longBodyOptionName(name) && (hasVal || rest[i].Literal || strings.HasSuffix(tok, "=")) {
				return true
			}
			if !hasVal && longValueOptionName(name) {
				i++ // the next word is this option's value
			}
			continue
		}
		if len(tok) >= 2 && tok[0] == '-' {
			if (dashDBodyClients[prog] && attachedShortBody(tok, 'd')) ||
				(dashFBodyClients[prog] && attachedShortBody(tok, 'F')) {
				return true
			}
			if len(tok) == 2 {
				if strings.IndexByte(shortValueOptions[prog], tok[1]) >= 0 {
					i++ // the next word is this option's value
				}
			} else if name, _, hasVal := strings.Cut(tok[1:], "="); !hasVal && longValueOptionName(name) {
				// The Go flag style these clients also accept:
				// -header takes the next word as its value.
				i++
			}
		}
	}
	return false
}

// shortValueOptions lists, per client without an option table, the
// lone short options that take the next word as their value. The
// letter meanings differ per client (-s is silent in ffuf but a delay
// in wfuzz, -c is colour in wfuzz but a config file in curl, which
// has its own table), so the sets cannot be merged. Boolean flags
// such as -v are absent on purpose: the word after them is read as an
// option in its own right.
var shortValueOptions = map[string]string{
	"grpcurl":     "dH",
	"ffuf":        "bdeHoptuwxX",
	"wfuzz":       "bdefHopRstz",
	"hurl":        "AEHbcjmoux",
	"fetch":       "BbfioSTw",
	"lwp-request": "Cmop",
}

// longValueOptionName reports whether a long option name (spelled with
// one dash or two) takes the next word as its value for the clients
// without an option table. Unlike short letters, a long name means
// the same thing across these clients (a header, a cookie, a proxy),
// so one set serves all of them. Boolean names such as verbose,
// plaintext and insecure are absent on purpose.
func longValueOptionName(name string) bool {
	switch name {
	case "header", "rpc-header", "reflect-header", "cookie", "user",
		"url", "wordlist", "method", "proxy", "replay-proxy", "output",
		"format", "authority", "cacert", "cert", "key", "servername",
		"user-agent", "import-path", "proto", "protoset",
		"connect-timeout", "max-time", "max-msg-sz", "timeout",
		"threads", "delay", "rate", "extensions", "encoder", "payload",
		"recursion-depth", "config", "request", "request-proto",
		"input-cmd", "input-shell", "debug-log", "maxtime",
		"maxtime-job", "file", "size", "wait", "credentials", "jobs",
		"max-redirs", "retry", "variable", "file-root",
		// ffuf and wfuzz filter and autocalibration options, spelled
		// with one dash by ffuf and two by wfuzz.
		"acc", "ach", "acs", "fc", "fs", "fw", "fl", "fr", "fmode",
		"mc", "ms", "mw", "ml", "mr", "mmode", "od", "of",
		"hc", "hs", "hw", "hl", "hr", "sc", "ss", "sw", "sl", "sh":
		return true
	}
	return false
}

// longBodyOptionName reports whether a long option name sends a
// request body, the names mutatingLongBodyFlagRe matches in text.
func longBodyOptionName(name string) bool {
	switch name {
	case "json", "upload-file", "post-data", "post-file", "body-data", "body-file":
		return true
	}
	return strings.HasPrefix(name, "data") || strings.HasPrefix(name, "form")
}

// attachedShortBody reports whether tok is a short body option with
// its value attached in a form the text patterns miss: the bare
// prefix of an expansion (-d"$BODY" reads as -d) or a value holding
// a space (-d'a b'). A plain attached value (-dfoo, -debug) is left
// to the text patterns, which already decide it.
func attachedShortBody(tok string, flag byte) bool {
	if len(tok) < 2 || tok[0] != '-' || tok[1] != flag {
		return false
	}
	return len(tok) == 2 || strings.ContainsAny(tok[2:], " \t")
}

// tableBodyOptionMutating is argvBodyOptionMutating for a client with
// an option table: bodyShorts are its short options that send a body
// (curl -d, -F and -T; wget has none, its -d is debug output), and
// the table's data options and upload-file are the long forms. The
// walk follows valueOptionNext, so an attached expansion that may be
// empty is read both ways, as in the config-file scanner.
func tableBodyOptionMutating(opts commandOptionSet, bodyShorts string, rest []callWord) bool {
	visited := make(map[int]bool)
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(rest) || visited[i] {
			continue
		}
		visited[i] = true
		w := rest[i]
		tok := wordPrefix(w)
		if w.Literal && tok == "--" {
			continue
		}
		next := []int{i + 1}
		if strings.HasPrefix(tok, "--") {
			name, _, hasVal := strings.Cut(tok[2:], "=")
			if (opts.longData[name] && name != "url-query") || name == "upload-file" {
				return true
			}
			if !hasVal && longOptionTakesValue(opts, name) {
				next = valueOptionNext(rest, i)
			}
		} else if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte(bodyShorts, tok[j]) >= 0 {
					return true
				}
				if opts.shortArgs[tok[j]] || opts.shortData[tok[j]] {
					// A value-taking option ends the
					// bundle; with no attached value it
					// consumes the next word.
					if j == len(tok)-1 {
						next = valueOptionNext(rest, i)
					}
					break
				}
				if !opts.shortFlags[tok[j]] {
					break
				}
			}
		}
		stack = append(stack, next...)
	}
	return false
}

// rawHTTPTransportProgs send whatever request text reaches their stdin
// over a raw connection, so printed request text piped to one is a real
// request even though no HTTP client program appears.
var rawHTTPTransportProgs = strSet("nc", "ncat", "netcat", "socat", "openssl")

// payloadMayRunHTTPClient reports whether command text that could not be
// classified (the nesting depth ran out) may still run an HTTP client, a
// script interpreter or a raw HTTP transport, looking through converted
// ssh, gdb and make readings, nested shells, and find or parallel
// children. It is a shallow scan, not a classification: printed text, an
// opaque command-text invocation with no explicit command, a local-only
// HTTPie request, a sqlmap direct database connection, an adb deeplink
// and a direct Android command do not count.
func payloadMayRunHTTPClient(payload string, nesting int) bool {
	if nesting > 8 {
		return true
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(payload), "")
	if err != nil {
		return false
	}
	found := false
	var checkWords func(words []callWord) bool
	checkWords = func(words []callWord) bool {
		readings, incomplete := unwrapReadings(words)
		if incomplete {
			return true
		}
		for _, r := range readings {
			if r.text != "" {
				if payloadMayRunHTTPClient(r.text, nesting+1) {
					return true
				}
				continue
			}
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			switch {
			case prog == "echo" || prog == "printf" || r.commandText ||
				isDirectAndroidCommand(r.prog, r.rest):
				continue
			case prog == "adb":
				isShell, remote := adbShellRemoteWords(r.rest)
				if isShell && payloadMayRunHTTPClient(joinRemoteWords(remote), nesting+1) {
					return true
				}
				continue
			case prog == "find" || prog == "parallel":
				var children []execChild
				if prog == "find" {
					children = findExecChildren(r.rest)
				} else {
					children = parallelChildren(r.rest)
				}
				for _, child := range children {
					if checkWords(child.words) {
						return true
					}
				}
				continue
			}
			if inner, _, ok := extractShellDashCParts(r.prog, r.rest); ok {
				if payloadMayRunHTTPClient(inner, nesting+1) {
					return true
				}
				continue
			}
			if inner, ok := extractEvalPayload(r.prog, r.rest); ok {
				if payloadMayRunHTTPClient(inner, nesting+1) {
					return true
				}
				continue
			}
			if httpieClientProgs[prog] {
				if mut, localOnly := httpieArgsMutating(prog, r.rest); localOnly && !mut {
					continue
				}
			}
			if (prog == "sqlmap" || prog == "sqlmap.py") && sqlmapDirectMode(r.rest) {
				continue
			}
			if httpClientProgs[prog] || isScriptInterpreter(prog) ||
				rawHTTPTransportProgs[prog] {
				return true
			}
		}
		return false
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		found = checkWords(words)
		return !found
	})
	return found
}

// payloadClientHosts collects the hosts a depth-exhausted payload's
// HTTP clients name, including a bare HTTPie host with no scheme
// (https target.lab.local/api name=x), which text host extraction
// alone misses. It mirrors payloadMayRunHTTPClient's shallow scan.
func payloadClientHosts(payload string, nesting int) []string {
	if nesting > 8 {
		return nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(payload), "")
	if err != nil {
		return nil
	}
	var hosts []string
	add := func(h string) { hosts = appendUniqueStrings(hosts, h) }
	var checkWords func(words []callWord)
	checkWords = func(words []callWord) {
		readings, _ := unwrapReadings(words)
		for _, r := range readings {
			if r.text != "" {
				for _, h := range payloadClientHosts(r.text, nesting+1) {
					add(h)
				}
				continue
			}
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			switch {
			case prog == "echo" || prog == "printf" || r.commandText ||
				isDirectAndroidCommand(r.prog, r.rest):
				continue
			case prog == "adb":
				if isShell, remote := adbShellRemoteWords(r.rest); isShell {
					for _, h := range payloadClientHosts(joinRemoteWords(remote), nesting+1) {
						add(h)
					}
				}
				continue
			case prog == "find" || prog == "parallel":
				var children []execChild
				if prog == "find" {
					children = findExecChildren(r.rest)
				} else {
					children = parallelChildren(r.rest)
				}
				for _, child := range children {
					checkWords(child.words)
				}
				continue
			}
			if inner, _, ok := extractShellDashCParts(r.prog, r.rest); ok {
				for _, h := range payloadClientHosts(inner, nesting+1) {
					add(h)
				}
				continue
			}
			if inner, ok := extractEvalPayload(r.prog, r.rest); ok {
				for _, h := range payloadClientHosts(inner, nesting+1) {
					add(h)
				}
				continue
			}
			if !httpClientProgs[prog] && !isScriptInterpreter(prog) &&
				!rawHTTPTransportProgs[prog] {
				continue
			}
			extractHostsFromText(joinRemoteWords(r.rest), add)
			if httpieClientProgs[prog] {
				if host := httpieURLHost(r.rest); host != "" {
					add(host)
				}
			}
		}
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		checkWords(words)
		return true
	})
	return hosts
}

// httpieURLHost returns the host of an HTTPie invocation's URL
// positional, which may carry no scheme. Options and an explicit
// method positional are skipped in HTTPie's own grammar.
func httpieURLHost(rest []callWord) string {
	var positionals []string
	endOfOptions := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if endOfOptions || !w.Literal {
			positionals = append(positionals, commandWordText(w))
			continue
		}
		tok := w.Value
		switch {
		case tok == "--":
			endOfOptions = true
		case strings.HasPrefix(tok, "--"):
			name, _, hasValue := strings.Cut(tok[2:], "=")
			if httpieLongValueOptions[name] && !hasValue && i+1 < len(rest) {
				i++
			}
		case len(tok) > 1 && tok[0] == '-':
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte("aops", tok[j]) < 0 {
					continue
				}
				if j == len(tok)-1 && i+1 < len(rest) {
					i++
				}
				break
			}
		default:
			positionals = append(positionals, tok)
		}
	}
	if len(positionals) == 0 {
		return ""
	}
	urlTok := positionals[0]
	if len(positionals) >= 2 && httpieMethodLike(urlTok) {
		urlTok = positionals[1]
	}
	if _, rest, ok := strings.Cut(urlTok, "://"); ok {
		urlTok = rest
	}
	if _, rest, ok := strings.Cut(urlTok, "@"); ok {
		urlTok = rest
	}
	host, _, _ := strings.Cut(urlTok, "/")
	host, _, _ = strings.Cut(host, "?")
	host, _, _ = strings.Cut(host, "#")
	if host == "" || strings.HasPrefix(host, ":") {
		return "localhost"
	}
	if name, port, ok := strings.Cut(host, ":"); ok && isAllDigits(port) {
		host = name
	}
	if strings.ContainsAny(host, "$*?[=<> \t\"'") {
		return ""
	}
	return host
}

// convertedReadingAction classifies one converted reading in its own
// context: the hosts its command names, whether it mutates, and the
// variables it reads through a real request (otherVars) or only through a
// skipped, printed one (skippedVars). A printed request names no host, so
// it records no baseline and requires none. The non-HTTP exclusions of
// classifyShellCommand apply here too: a local-only HTTPie request, a
// sqlmap direct database connection, an adb deeplink and a direct Android
// command name no HTTP host, while an adb shell HTTP client keeps its
// hosts and mutation.
func convertedReadingAction(r wrappedCommand, depth int, ctx shellClassifyContext) (hosts []string, mutating bool, otherVars, skippedVars map[string]bool, externalVars []printedVarUse) {
	budget := ctx.budget
	if payload, payloadIdx, ok := extractShellDashCParts(r.prog, r.rest); ok {
		// The words after the payload are the $0 name and the
		// positional arguments supplied to the nested shell. A
		// host supplied that way never appears in the payload
		// text, so it is collected from the supplied word the
		// payload reads through a real request, and dropped
		// when only a printed request reads it.
		supplied := r.rest[payloadIdx+1:]
		subHosts, subMut, _, parsed, subIncomplete, subSkippedOnly, subOther, subExternal, _ := classifyShellCommandCtx(payload, depth+1, ctx)
		if !parsed {
			if depth+1 > 3 && strings.TrimSpace(payload) != "" {
				// The classification depth ran out with
				// command text still unclassified. That
				// is not a confirmed read: the text
				// check misses an implicit HTTPie body
				// item, so a payload that may run an
				// HTTP client fails closed as a possible
				// mutation of the hosts it names, like
				// the non-converted fallback. Printed
				// text, an opaque command with no
				// explicit command, and the local-only
				// and direct-database exclusions keep
				// their verdict and name no host.
				if textMatchesMutatingHTTP(r.text) || payloadMayRunHTTPClient(payload, 0) {
					extractHostsFromText(r.text, func(h string) { hosts = append(hosts, h) })
					hosts = appendUniqueStrings(hosts, payloadClientHosts(payload, 0)...)
					return hosts, true, nil, nil, nil
				}
				skipped := map[string]bool{}
				for _, name := range envParamRefs(r.rest...) {
					skipped[name] = true
				}
				for _, w := range r.rest {
					for _, name := range collectParamRefs(w.word) {
						skipped[name] = true
					}
				}
				return nil, false, nil, skipped, nil
			}
			extractHostsFromText(r.text, func(h string) { hosts = append(hosts, h) })
			return hosts, textMatchesMutatingHTTP(r.text), nil, nil, nil
		}
		subMut = subMut || subIncomplete
		hosts = subHosts
		otherVars = map[string]bool{}
		skippedVars = map[string]bool{}
		addSupplied := func(name string, target map[string]bool, collect bool) bool {
			var words []callWord
			switch {
			case name == "@" || name == "*":
				if len(supplied) > 1 {
					words = supplied[1:]
				}
			case isPositionalName(name):
				if n, err := strconv.Atoi(name); err == nil && n < len(supplied) {
					words = supplied[n : n+1]
				}
			default:
				return false
			}
			for _, w := range words {
				if collect {
					extractHostsFromText(commandWordText(w), func(h string) { hosts = append(hosts, h) })
				}
				for _, ref := range envParamRefs(w) {
					target[ref] = true
				}
				for _, ref := range collectParamRefs(w.word) {
					target[ref] = true
				}
			}
			return true
		}
		for name := range subOther {
			if !addSupplied(name, otherVars, true) {
				otherVars[name] = true
			}
		}
		for name := range subSkippedOnly {
			if !addSupplied(name, skippedVars, false) {
				skippedVars[name] = true
			}
		}
		for name, parentDepth := range subExternal {
			externalVars = append(externalVars, printedVarUse{name: name, parentDepth: parentDepth})
		}
		return hosts, subMut, otherVars, skippedVars, externalVars
	}
	vars := map[string]bool{}
	for _, name := range envParamRefs(r.rest...) {
		vars[name] = true
	}
	for _, w := range r.rest {
		for _, name := range collectParamRefs(w.word) {
			vars[name] = true
		}
	}
	if r.prog == "echo" || r.prog == "printf" || isCommandTextProg(r.prog) || isDirectAndroidCommand(r.prog, r.rest) {
		// Printed text, a command-text invocation with no
		// explicit command (its destination is not a host),
		// and a direct Android command send no HTTP request.
		return nil, false, nil, vars, nil
	}
	if r.prog == "adb" {
		isShell, remote := adbShellRemoteWords(r.rest)
		if !isShell {
			return nil, false, nil, vars, nil
		}
		subHosts, subMut, httpClient := adbShellHTTPAction(remote, depth+1, budget)
		if !httpClient {
			return nil, false, nil, vars, nil
		}
		return subHosts, subMut, vars, nil, nil
	}
	mutating = commandMatchesMutatingHTTP(r.prog, r.rest, r.text, nil, depth, budget)
	if (strings.EqualFold(r.prog, "sqlmap") || strings.EqualFold(r.prog, "sqlmap.py")) &&
		sqlmapDirectMode(r.rest) && !mutating {
		return nil, false, nil, vars, nil
	}
	if httpieClientProgs[strings.ToLower(r.prog)] {
		if mut, localOnly := httpieArgsMutating(strings.ToLower(r.prog), r.rest); localOnly && !mut {
			return nil, false, nil, vars, nil
		}
	}
	extractHostsFromText(r.text, func(h string) { hosts = append(hosts, h) })
	// A direct inferior (gdb --args curl -K -) reads its request
	// from the files and stdin its own options name, in the
	// filesystem context the caller resolved for it.
	inputHosts, inputVars, inputExternalVars := consumeReadingInputs(ctx, r.prog, r.rest, mutating)
	hosts = append(hosts, inputHosts...)
	for _, name := range inputVars {
		vars[name] = true
	}
	// A converted shell or interpreter inferior reading its
	// script from stdin (gdb --args sh < script, an ssh remote
	// python3 fed a printed script) runs that script exactly as
	// a direct invocation does, so its stdin text is classified
	// as script source in this reading's filesystem context: a
	// GET in the script keeps its host for baseline credit, a
	// POST charges it, and a print-only script names nothing.
	// Possible script contents charge only a mutation they may
	// make, never a read-only baseline.
	prog := strings.ToLower(wrapperProgramBase(r.prog))
	stdinScript := false
	switch {
	case isShellWrapper(prog):
		inv := parseShellInvocation(prog, r.rest)
		stdinScript = inv.stdinScript && !inv.exits
	case isScriptInterpreter(prog):
		inv := parseInterpreterInvocation(prog, r.rest)
		stdinScript = (inv.stdinScript || inv.loopStdin) && !inv.exits && !inv.hasCode
	}
	if stdinScript {
		scriptCtx := shellClassifyContext{
			conditional: ctx.conditional, budget: budget,
		}
		if ctx.files != nil {
			scriptCtx.files = ctx.files.clone()
		}
		if ctx.stdinText != "" {
			scriptHosts, scriptMut, request := classifyScriptText(prog, ctx.stdinText, depth, scriptCtx)
			if request {
				hosts = append(hosts, scriptHosts...)
				for _, name := range ctx.stdinVars {
					vars[name] = true
				}
				inputExternalVars = append(inputExternalVars, ctx.stdinExternalVars...)
				if scriptMut {
					mutating = true
				}
				if ctx.stdinConsumed != nil {
					*ctx.stdinConsumed = true
				}
			}
		}
		if ctx.stdinPossibleText != "" {
			possibleCtx := scriptCtx
			possibleCtx.conditional = true
			possibleHosts, possibleMut, possibleRequest := classifyScriptText(prog, ctx.stdinPossibleText, depth, possibleCtx)
			if possibleRequest && possibleMut {
				hosts = append(hosts, possibleHosts...)
				for _, name := range ctx.stdinPossibleVars {
					vars[name] = true
				}
				inputExternalVars = append(inputExternalVars, ctx.stdinPossibleExternalVars...)
				mutating = true
			}
		}
		if ctx.files.textOverflow() {
			// Capped script text is uninspected past the
			// cap, and a record whose budget ran out
			// before it was printed keeps its hosts with
			// no text at all: keep the hosts its full
			// contents named and fail closed as a
			// possible mutation, since this verdict
			// carries no separate incomplete flag.
			hosts = append(hosts, ctx.stdinHosts...)
			hosts = append(hosts, ctx.stdinPossibleHosts...)
			for _, name := range ctx.stdinVars {
				vars[name] = true
			}
			for _, name := range ctx.stdinPossibleVars {
				vars[name] = true
			}
			inputExternalVars = append(inputExternalVars, ctx.stdinExternalVars...)
			inputExternalVars = append(inputExternalVars, ctx.stdinPossibleExternalVars...)
			mutating = true
		}
	}
	if ctx.files != nil {
		for _, file := range outputFileNames(r.prog, r.rest) {
			ctx.files.outputOverwrite(file)
		}
	}
	return hosts, mutating, vars, nil, inputExternalVars
}

// clientMutatesHTTP reports whether words, a command line found in a script,
// may run an HTTP client that sends a mutating request. A converted reading
// carries its own command text, so that text is classified as the shell
// command it runs: an ssh, gdb or make payload is a sh reading, not an HTTP
// client, and an HTTP-client-only check would miss its POST. When the text
// does not parse, the conservative text check decides.
func clientMutatesHTTP(words []callWord, text string, depth int, budget *runnerExpansionBudget) bool {
	readings, incomplete := unwrapReadings(words)
	return incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool {
		if r.commandText && r.text != "" {
			// A converted command is judged as the shell text
			// it is, in its own context.
			if _, mut, _, parsed, incomplete, _, _, _ := classifyShellCommandWithBudget(r.text, depth+1, budget); parsed {
				return mut || incomplete
			}
			return textMatchesMutatingHTTP(r.text)
		}
		// The flag checks read the unwrapped client's own words,
		// joined without quoting: a wrapper option value in the
		// group text is not a client flag, while a concatenated
		// fragment ("curl " + "-X POST ") still spells its flags
		// out across the join. The override and raw-request
		// checks keep the whole group text.
		flagText := joinClientFlagWords(r.prog, r.rest)
		return httpClientProgs[strings.ToLower(r.prog)] && commandMatchesMutatingHTTPTexts(r.prog, r.rest, text, flagText, text, nil, depth, budget)
	})
}

// joinClientFlagWords renders a script-found client's argv for the
// flag patterns: the program and its words joined with spaces, each
// word as written. A word built at run time contributes its fixed
// literal prefix, so an attached option (--data="$BODY" in shell
// text, a fragment here) keeps the option the patterns look for.
func joinClientFlagWords(prog string, rest []callWord) string {
	parts := make([]string, 0, len(rest)+1)
	parts = append(parts, prog)
	for _, w := range rest {
		v := w.Value
		if !w.Literal {
			v = wordPrefix(w)
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

func extractScriptPayloads(prog string, rest []callWord, stmt *syntax.Stmt) []string {
	var payloads []string
	isPHP := prog == "php" || strings.HasPrefix(prog, "php")
	isPS := prog == "pwsh" || prog == "powershell"
	isPy := prog == "python" || strings.HasPrefix(prog, "python")

	addWord := func(w callWord) {
		var val string
		if w.Literal {
			val = w.Value
		} else if w.word != nil {
			val = renderWordUnquotedShallow(w.word)
		}
		if strings.TrimSpace(val) != "" {
			payloads = append(payloads, val)
		}
	}

	endOfFlags := false
	codeSeen := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if endOfFlags || !w.Literal {
			if !codeSeen {
				addWord(w)
			}
			continue
		}
		tok := w.Value
		if codeSeen && (tok == "--" || tok == "-" || !strings.HasPrefix(tok, "-")) {
			// Everything after an inline code option is the program's argv,
			// not another script to scan.
			continue
		}
		if tok == "--" {
			endOfFlags = true
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			addWord(w)
			continue
		}
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "--eval=") {
			if orig := tok[len("--eval="):]; strings.TrimSpace(orig) != "" {
				payloads = append(payloads, orig)
			}
			codeSeen = true
			continue
		}
		if strings.HasPrefix(lower, "--print=") {
			if orig := tok[len("--print="):]; strings.TrimSpace(orig) != "" {
				payloads = append(payloads, orig)
			}
			codeSeen = true
			continue
		}
		if isPS {
			if strings.HasPrefix(lower, "-command=") {
				if orig := tok[len("-command="):]; strings.TrimSpace(orig) != "" {
					payloads = append(payloads, orig)
				}
				codeSeen = true
				continue
			}
			if strings.HasPrefix(lower, "--command=") {
				if orig := tok[len("--command="):]; strings.TrimSpace(orig) != "" {
					payloads = append(payloads, orig)
				}
				codeSeen = true
				continue
			}
			if lower == "-c" || lower == "-command" || lower == "--command" {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				codeSeen = true
				continue
			}
		}
		switch tok {
		case "-c", "-e", "-E", "-p", "--eval", "--print":
			if i+1 < len(rest) {
				addWord(rest[i+1])
				i++
			}
			codeSeen = true
			continue
		case "-r", "-R", "-B", "-F":
			if isPHP {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				codeSeen = true
				continue
			}
		}
		// Attached inline-code forms like python3 -c'code', perl -e'code', php -r'code'.
		if !strings.HasPrefix(tok, "--") && len(tok) > 2 {
			if isPy && strings.HasPrefix(tok, "-c") {
				payloads = append(payloads, tok[2:])
				codeSeen = true
				continue
			}
			if !isPy && !isPS && (strings.HasPrefix(tok, "-e") || strings.HasPrefix(tok, "-E")) {
				payloads = append(payloads, tok[2:])
				codeSeen = true
				continue
			}
			if isPHP && strings.HasPrefix(tok, "-r") {
				payloads = append(payloads, tok[2:])
				codeSeen = true
				continue
			}
			// Combined short flags ending with an inline-code option, e.g.
			// python3 -dc '...' or perl -ne '...' or ruby -pe '...'.
			last := tok[len(tok)-1]
			if (isPy && last == 'c') || (!isPy && !isPS && (last == 'e' || last == 'E')) || (isPHP && last == 'r') {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				codeSeen = true
				continue
			}
		}
		// Known non-code interpreter flags that consume a separate argument.
		switch tok {
		case "-W", "-X", "-m", "--require", "--check-hash-based-pycs":
			if i+1 < len(rest) {
				i++
			}
			continue
		case "-r":
			if !isPHP && i+1 < len(rest) {
				i++
			}
			continue
		}
		// Other interpreter flags (such as python3 -d, -u, -v) are skipped.
	}

	if stmt != nil {
		for _, r := range stmt.Redirs {
			if r.Hdoc != nil {
				if h := strings.TrimSpace(renderWordShallow(r.Hdoc)); h != "" {
					payloads = append(payloads, h)
				}
			}
		}
	}
	return payloads
}

type scriptLiteralSpan struct {
	value string
	start int
	end   int
}

func extractScriptLiterals(s string) []scriptLiteralSpan {
	var out []scriptLiteralSpan
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		if c != '"' && c != '\'' && c != '`' {
			i++
			continue
		}
		start := i
		// Triple-quoted strings (Python/Groovy/etc.).
		if (c == '"' || c == '\'') && i+2 < n && s[i+1] == c && s[i+2] == c {
			quote := s[i : i+3]
			i += 3
			contentStart := i
			endIdx := strings.Index(s[i:], quote)
			if endIdx >= 0 {
				out = append(out, scriptLiteralSpan{
					value: s[contentStart : i+endIdx],
					start: start,
					end:   i + endIdx + 3,
				})
				i += endIdx + 3
				continue
			}
			break
		}
		i++
		var sb strings.Builder
		closed := false
		for i < n {
			ch := s[i]
			if ch == '\\' && i+1 < n && c != '`' {
				next := s[i+1]
				switch next {
				case '"', '\'', '\\':
					sb.WriteByte(next)
				default:
					sb.WriteByte(ch)
					sb.WriteByte(next)
				}
				i += 2
				continue
			}
			if ch == c {
				i++
				closed = true
				break
			}
			sb.WriteByte(ch)
			i++
		}
		if closed {
			out = append(out, scriptLiteralSpan{
				value: sb.String(),
				start: start,
				end:   i,
			})
		}
	}
	return out
}

// isCommandWrapperName reports whether prog runs the rest of its own argv as a
// command, so unwrapReadings can step past it. The runners that take the
// command as text (su, runuser, script and sg, and watch without -x) are
// stepped past by runnerCommandReadings instead, and parallel keeps its
// child after its own template syntax (see parallelChild).
func isCommandWrapperName(prog string) bool {
	switch prog {
	case "time", "busybox":
		return true
	case "su", "runuser", "script", "parallel":
		return false
	}
	_, ok := wrapperSpecs[prog]
	return ok
}

func scriptPayloadMatchesMutatingHTTP(prog, payload string, depth int, budget *runnerExpansionBudget) bool {
	if mutatingScriptCallRe.MatchString(payload) || oneLinerNamesMutatingCall(payload) || scriptPositionalMethodMutating(payload) || curlShortBodyRe.MatchString(payload) || configFileTextMutating(payload) {
		return true
	}
	if depth >= 3 {
		return false
	}
	if prog == "pwsh" || prog == "powershell" {
		if _, subMut, _, subOK, subIncomplete, _, _, _ := classifyShellCommandWithBudget(payload, depth+1, budget); subOK && (subMut || subIncomplete) {
			return true
		}
	}
	spans := extractScriptLiterals(payload)
	for _, sp := range spans {
		lit := strings.TrimSpace(sp.value)
		if lit == "" {
			continue
		}
		if _, subMut, _, subOK, subIncomplete, _, _, _ := classifyShellCommandWithBudget(lit, depth+1, budget); subOK {
			if subMut || subIncomplete {
				return true
			}
			continue
		}
		// Fallback for partial shell strings inside script concatenation that fail bash parsing.
		fields := strings.Fields(lit)
		if len(fields) > 0 {
			words := make([]callWord, len(fields))
			for i, f := range fields {
				words[i] = callWord{Value: f, Literal: true, AssignLike: hasAssignPrefix(f), rendered: true, raw: true}
			}
			if clientMutatesHTTP(words, lit, depth+1, budget) {
				return true
			}
		}
	}
	// Inspect argv-style literal sequences such as subprocess.run(["curl", "-X", "POST", url])
	// or concatenated shell strings like "curl " + "-X POST ".
	for i := 0; i < len(spans); i++ {
		first := strings.TrimSpace(spans[i].value)
		if first == "" {
			continue
		}
		firstTok := canonicalWrapperProg(strings.ToLower(path.Base(first)))
		if !httpClientProgs[firstTok] && !isCommandWrapperName(firstTok) && !isCommandTextProg(firstTok) {
			continue
		}
		group := []callWord{{Value: first, Literal: true}}
		rawParts := []string{first}
		for j := i + 1; j < len(spans); j++ {
			between := payload[spans[j-1].end:spans[j].start]
			if strings.ContainsAny(between, ";\n|&") {
				break
			}
			val := strings.TrimSpace(spans[j].value)
			if val == "" {
				continue
			}
			group = append(group, callWord{Value: val, Literal: true, AssignLike: hasAssignPrefix(val)})
			rawParts = append(rawParts, val)
		}
		if len(group) < 2 {
			continue
		}
		if clientMutatesHTTP(group, strings.Join(rawParts, " "), depth+1, budget) {
			return true
		}
	}
	return false
}

// methodOverrideMutating reports whether text carries a method
// override header whose complete value is a mutating method or needs
// runtime expansion. The value is read as one token, so an expansion
// anywhere in it ($(printf POST), `printf POST`, $1, P"$M") makes it
// unknown and it fails closed, while a literal GET, HEAD or OPTIONS
// stays read-only and prose after a literal value is not part of it.
func methodOverrideMutating(text string) bool {
	for _, loc := range methodOverrideHeaderRe.FindAllStringSubmatchIndex(text, -1) {
		rest := text[loc[1]:]
		if loc[4] >= 0 && loc[5] > loc[4] {
			// A quoted header name before the colon is not by
			// itself a dict or object entry: in shell text
			// "X-HTTP-Method-Override":"$METHOD" is one header
			// word built by concatenation, and the value expands
			// before curl sends it. Dictionary parsing, where
			// the value is the one string after the colon and a
			// neighboring entry after a comma is not part of it,
			// runs only when the surrounding syntax establishes
			// a mapping entry (see overrideEntryContext). A
			// brace group in shell argument position is brace
			// expansion building header words, so its value
			// keeps the entry boundary but expands like shell
			// text. A plain shell header keeps the shell-value
			// reading, with no enclosing quote: the name's
			// quote pair closed before the colon, so the value
			// starts outside it.
			value, unknown, literal, consumed := dictOverrideValueToken(rest)
			switch overrideEntryContext(text, loc) {
			case overrideMappingEntry:
				// The mapping context alone decides, not
				// whether the value happens to end at an
				// entry terminator: "P" + suffix is an
				// expression whose complete value is only
				// known at run time, and discarding that
				// unknown result for want of a comma or
				// brace after it read the override as the
				// literal prefix. A literal value followed
				// by anything but a terminator is the same
				// shape ("GET" if cond else "POST"), so it
				// fails closed too.
				if unknown || !overrideEntryTerminator(rest, consumed) {
					return true
				}
				if value == "" {
					continue
				}
				if !literal && (strings.ContainsAny(value, "$`") || strings.Contains(value, "{{")) {
					return true
				}
				if isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])")) {
					return true
				}
				continue
			case overrideBraceExpansionEntry:
				if overrideEntryTerminator(rest, consumed) {
					if unknown || strings.ContainsAny(value, "$`") ||
						strings.Contains(value, "{{") ||
						isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])")) {
						return true
					}
					continue
				}
			}
			if overrideReadingMutating(rest, 0) {
				return true
			}
			continue
		}
		if overrideReadingMutating(rest, 0) {
			return true
		}
		// A quote right before the header name may enclose the
		// header string, so the value starts inside that quote
		// and its closing quote is not an opening value quote:
		// curl -H "X-HTTP-Method-Override: "POST and
		// curl -H 'X-HTTP-Method-Override: POST'"" both pass a
		// literal POST. The same quote can instead close a
		// previous word or belong to a nested script string, and
		// the text alone cannot always tell, so both readings are
		// checked and either mutating reading fails closed. A
		// literal GET stays read-only under both.
		if loc[2] > 0 && (text[loc[2]-1] == '\'' || text[loc[2]-1] == '"') &&
			overrideReadingMutating(rest, text[loc[2]-1]) {
			return true
		}
	}
	return false
}

// overrideEntryKind is the group a quoted override header name sits
// in, as established by the syntax before it.
type overrideEntryKind int

const (
	overrideNoEntry overrideEntryKind = iota
	overrideMappingEntry
	overrideBraceExpansionEntry
)

// overrideEntryContext classifies the quoted header name at loc by
// the syntax before it, independently of how its value ends. The
// opening quote must follow the brace that opens the group or the
// comma after a previous entry inside such a brace; the brace then
// decides whether the group is a dict or object literal
// (headers={...}) or shell brace expansion building header words
// (curl -H {"X-HTTP-Method-Override":"$METHOD",unused}). Anything
// else is plain shell concatenation. The backward search for the
// opening brace is bounded like the value scan, so repeated header
// text cannot make it quadratic; an entry whose brace sits past
// the bound keeps the shell reading and fails closed. The search
// is string-aware: punctuation inside a neighboring entry's
// strings ({"X-Note":";","X-HTTP-Method-Override":"PO" "ST"}, or a
// brace inside a neighboring value) is data, not syntax, so it
// neither ends the search nor counts toward brace depth. When the
// header name itself is written with escaped quotes, as in a dict
// inside a double-quoted script string, the neighboring delimiters
// are escaped the same way and still delimit their strings;
// otherwise an escaped quote inside a neighboring string does not
// end it.
func overrideEntryContext(text string, loc []int) overrideEntryKind {
	if loc[2] == 0 {
		return overrideNoEntry
	}
	open := text[loc[2]-1]
	if open != text[loc[4]] {
		return overrideNoEntry
	}
	start := loc[2] - 1
	escaped := start > 0 && text[start-1] == '\\'
	if escaped {
		start--
	}
	i := start - 1
	for i >= 0 && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n') {
		i--
	}
	if i < 0 {
		return overrideNoEntry
	}
	switch text[i] {
	case '{':
		return overrideBraceContext(text, i)
	case ',':
		var braceDepth, parenDepth, bracketDepth int
		var quote byte
		for k := i - 1; k >= 0 && i-k <= maxOverrideValueScan; k-- {
			c := text[k]
			if quote != 0 {
				if c == quote && (escaped || !overrideQuoteEscaped(text, k)) {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"', '`':
				quote = c
			case '}':
				braceDepth++
			case '{':
				if braceDepth == 0 {
					return overrideBraceContext(text, k)
				}
				braceDepth--
			case ')':
				parenDepth++
			case '(':
				if parenDepth == 0 {
					return overrideNoEntry
				}
				parenDepth--
			case ']':
				bracketDepth++
			case '[':
				if bracketDepth == 0 {
					return overrideNoEntry
				}
				bracketDepth--
			case ';':
				if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
					return overrideNoEntry
				}
			}
		}
	}
	return overrideNoEntry
}

// overrideQuoteEscaped reports whether the quote at i is escaped by
// an odd run of backslashes.
func overrideQuoteEscaped(text string, i int) bool {
	n := 0
	for i-1-n >= 0 && text[i-1-n] == '\\' {
		n++
	}
	return n%2 == 1
}

// overrideEntryTerminator reports whether the value ending at
// consumed in rest ends where an entry ends, at a comma or the
// closing brace, allowing whitespace and a comment between the
// value and the terminator. The skip stays inside the value scan
// bound, so a long comment cannot make repeated headers rescan it.
func overrideEntryTerminator(rest string, consumed int) bool {
	j := consumed
	for j < len(rest) && j-consumed <= maxOverrideValueScan {
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\r' || rest[j] == '\n') {
			j++
		}
		switch {
		case j < len(rest) && rest[j] == '#',
			j+1 < len(rest) && rest[j] == '/' && rest[j+1] == '/':
			for j < len(rest) && rest[j] != '\n' && j-consumed <= maxOverrideValueScan {
				j++
			}
		case j+1 < len(rest) && rest[j] == '/' && rest[j+1] == '*':
			limit := consumed + maxOverrideValueScan
			if limit > len(rest) {
				limit = len(rest)
			}
			if j+2 > limit {
				return false
			}
			end := strings.Index(rest[j+2:limit], "*/")
			if end < 0 {
				return false
			}
			j += 2 + end + 2
		default:
			return j < len(rest) && (rest[j] == ',' || rest[j] == '}')
		}
	}
	return false
}

// overrideBraceContext classifies the brace at i. A mapping brace
// sits in expression position: after an assignment, a delimiter, a
// quote or an operator (headers={...}, fetch(url, {...}),
// headers: {...}, '{"X-HTTP-Method-Override":...}'), or after a
// keyword that takes an expression (return {...}). A brace in
// shell argument position is brace expansion building words,
// whether attached to a word (curl -H{"a":"b",...}), following a
// command or option word (curl -H {"X-HTTP-Method-Override":
// "$METHOD",unused}, where the quoted key after the comma does not
// make it a dict either), attached to a long option
// (--header={...}), or opening a command after a separator. The
// shell reading fails closed on an expanded value while keeping a
// literal read-only alternative read-only.
func overrideBraceContext(text string, i int) overrideEntryKind {
	if i == 0 {
		return overrideMappingEntry
	}
	if c := text[i-1]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/' || c == '$' {
		return overrideBraceExpansionEntry
	}
	j := i - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r' || text[j] == '\n') {
		j--
	}
	if j < 0 {
		return overrideMappingEntry
	}
	switch c := text[j]; {
	case c == '=':
		// headers={...} assigns a dict; --header={...} is a
		// shell word whose brace group expands.
		k := j - 1
		for k >= 0 && (text[k] == ' ' || text[k] == '\t') {
			k--
		}
		end := k
		for k >= 0 && (text[k] >= 'a' && text[k] <= 'z' || text[k] >= 'A' && text[k] <= 'Z' ||
			text[k] >= '0' && text[k] <= '9' || text[k] == '-' || text[k] == '_') {
			k--
		}
		if end > k && text[k+1] == '-' {
			return overrideBraceExpansionEntry
		}
		return overrideMappingEntry
	case strings.IndexByte("(:,[", c) >= 0:
		return overrideMappingEntry
	case c == '\'' || c == '"' || c == '`':
		return overrideMappingEntry
	case strings.IndexByte("?!~+*%<>", c) >= 0:
		return overrideMappingEntry
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
		k := j
		for k >= 0 && (text[k] >= 'a' && text[k] <= 'z' || text[k] >= 'A' && text[k] <= 'Z' ||
			text[k] >= '0' && text[k] <= '9' || text[k] == '_') {
			k--
		}
		switch text[k+1 : j+1] {
		case "return", "yield", "await", "throw", "case":
			return overrideMappingEntry
		}
		return overrideBraceExpansionEntry
	default:
		return overrideBraceExpansionEntry
	}
}

// overrideReadingMutating classifies one override value reading,
// with enclosing as the quote the value starts inside, if any.
func overrideReadingMutating(rest string, enclosing byte) bool {
	value, unknown := overrideValueToken(rest, enclosing)
	if unknown {
		return true
	}
	if value == "" {
		return false
	}
	if strings.ContainsAny(value, "$`") || strings.Contains(value, "{{") {
		return true
	}
	return isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])"))
}

// maxOverrideValueScan bounds how much text one override value scan
// reads. A value that does not terminate within the bound (an
// unmatched parenthesis, quote or backtick in repeated header text)
// is unknown and fails closed, instead of every repeated header
// rescanning the remaining suffix. Real method values and the
// expansions that produce them sit far inside the bound.
const maxOverrideValueScan = 4096

// overrideValueToken reads one header value from the text after the
// colon, as the one shell word or raw header line it is written as.
// enclosing is the quote the header name was written inside, if any,
// so the value starts in that quote context and the header's closing
// quote ends that segment instead of opening a value quote that
// swallows the next word. Adjacent quoted and unquoted segments are
// one value, so the scan continues through them until an unquoted
// separator and the quote delimiters are not part of the value:
// ""$METHOD, "P"$M" and "PO"ST classify by their complete value, not
// by their first segment. Spaces inside a command substitution or
// backticks stay in the value for the same reason. An escaped line
// ending ends the value, so a raw request written with printf
// escapes (POST\r\n) classifies by the method before the escape.
// unknown reports a value the shell would expand before sending (an
// unquoted glob, bracket patterns included) or one that does not
// terminate within maxOverrideValueScan; both fail closed. A quoted
// glob is literal text.
func overrideValueToken(rest string, enclosing byte) (value string, unknown bool) {
	var buf strings.Builder
	quote := enclosing
	depth := 0
	inBackticks := false
	scan := rest
	if len(scan) > maxOverrideValueScan {
		scan = scan[:maxOverrideValueScan]
	}
	for i := 0; i < len(scan); i++ {
		c := scan[i]
		if c == '\\' && escapedLineEnding(scan[i:]) {
			return buf.String(), unknown
		}
		switch quote {
		case '\'':
			if c == '\'' {
				quote = 0
			} else {
				buf.WriteByte(c)
			}
			continue
		case '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(scan) && strings.IndexByte(`"$`+"`"+`\`, scan[i+1]) >= 0:
				i++
				buf.WriteByte(scan[i])
			default:
				buf.WriteByte(c)
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			// A quote right before a separator after value text
			// closes the quoted string the header was written
			// in ('X-HTTP-Method-Override: POST' URL), so the
			// value ends there instead of swallowing the next
			// word as a quoted segment. The value was quoted,
			// so a glob character in it is literal text.
			if buf.Len() > 0 && (i+1 >= len(scan) || isOverrideSeparator(scan[i+1])) {
				return buf.String(), i+1 >= len(scan) && len(rest) > len(scan)
			}
			quote = c
		case c == '`':
			inBackticks = !inBackticks
			buf.WriteByte(c)
		case c == '\\' && i+1 < len(scan):
			// An escaped character is literal value text: it
			// opens no quote, ends no word and expands no glob.
			i++
			buf.WriteByte(scan[i])
		case c == '(' && !inBackticks:
			depth++
			buf.WriteByte(c)
		case c == ')' && !inBackticks:
			if depth > 0 {
				depth--
			}
			buf.WriteByte(c)
		case isOverrideSeparator(c) && depth == 0 && !inBackticks:
			return buf.String(), unknown
		default:
			if c == '*' || c == '?' {
				unknown = true
			}
			if c == '[' {
				if n, overflow := bracketGlobLen(scan[i:]); n > 0 || overflow {
					unknown = true
				}
			}
			buf.WriteByte(c)
		}
	}
	if len(rest) > maxOverrideValueScan {
		return buf.String(), true
	}
	return buf.String(), unknown
}

func isOverrideSeparator(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '&', '|':
		return true
	}
	return false
}

// maxBracketGlobScan bounds the bracket pattern scan. Real character
// classes and ranges sit far inside it; the bound keeps repeated
// unmatched brackets from rescanning the remaining text each time.
const maxBracketGlobScan = 256

// bracketGlobLen returns the length of the bracket glob pattern at
// the start of s, brackets included, or 0 when s does not start with
// one. A leading ! or ^ negates the class and a ] right after the
// opening (or the negation) is a literal member, as in the shell. A
// pattern holding whitespace, a quote, an expansion or a shell
// separator is not one word's glob: in script text that spelling is
// a list or array literal (["curl", "-X", "POST"]), whose brackets
// delimit the elements instead. overflow reports a class that is
// still glob-shaped when the scan bound runs out: the closing
// bracket may sit past the bound and the shell can still expand the
// class (P[<256 letters including O>]ST expands to POST), so the
// caller must fail closed instead of reading the value as a literal.
// The bound itself is preserved; the scan never searches past it.
func bracketGlobLen(s string) (n int, overflow bool) {
	if len(s) < 3 || s[0] != '[' {
		return 0, false
	}
	i := 1
	if s[i] == '!' || s[i] == '^' {
		i++
	}
	if i < len(s) && s[i] == ']' {
		i++
	}
	start := i
	for ; i < len(s) && i <= maxBracketGlobScan; i++ {
		c := s[i]
		if c == ']' {
			if i == start {
				return 0, false
			}
			return i + 1, false
		}
		if strings.IndexByte(" \t\r\n'\"`$\\;&|(){}<>", c) >= 0 {
			return 0, false
		}
	}
	if i < len(s) {
		return 0, true
	}
	return 0, false
}

// dictOverrideValueToken reads the value of a dict or object entry
// ("X-HTTP-Method-Override": "GET", as in a Python headers dict, a
// JavaScript headers object or JSON) from the text after the colon.
// The value is one string, with implicit or + concatenation of
// further strings, and it ends at its closing quote: a neighboring
// entry after a comma is outside the value even when no space
// follows the comma, so headers={"X-HTTP-Method-Override":"GET",
// "X-Note":"$M"} stays read-only. literal reports a quoted value,
// whose $ is literal text rather than an expansion, and consumed is
// where the value ends in rest, so the caller can check that an
// entry terminator follows it. An f-string or template
// interpolation, a concatenation with a non-string, an unquoted
// glob, a non-string value that is not a literal method name (a
// variable holding the method) and an unterminated string are
// unknown and fail closed. Every scan here stays inside
// maxOverrideValueScan: a value that does not terminate within the
// bound is unknown, instead of every repeated header name rescanning
// the remaining suffix. Shell concatenation stays with
// overrideValueToken: this reader's result only counts where
// overrideEntryContext establishes a mapping or brace-expansion
// entry.
func dictOverrideValueToken(rest string) (value string, unknown, literal bool, consumed int) {
	limit := len(rest)
	if limit > maxOverrideValueScan {
		limit = maxOverrideValueScan
	}
	var buf strings.Builder
	i := 0
	segments := 0
	for {
		for i < limit && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\r' || rest[i] == '\n') {
			i++
		}
		if i >= limit {
			return buf.String(), true, false, i
		}
		segment, n, segUnknown, ok := dictStringSegment(rest[i:limit])
		if !ok {
			if segments > 0 {
				// Concatenated with something that is not a
				// string literal, so the complete value is
				// only known at run time.
				return buf.String(), true, false, i
			}
			j := i
			for j < limit && strings.IndexByte(" \t\r\n,})]", rest[j]) < 0 {
				j++
			}
			if j >= limit && j < len(rest) && strings.IndexByte(" \t\r\n,})]", rest[j]) < 0 {
				// The token does not terminate within the
				// bound, so its complete value is unknown.
				return rest[i:j], true, false, j
			}
			token := rest[i:j]
			if strings.ContainsAny(token, "*?") || (strings.Contains(token, "[") && bracketGlobIn(token)) {
				return token, true, false, j
			}
			if !isMutatingHTTPMethod(token) && !isReadOnlyHTTPMethod(token) {
				return token, true, false, j
			}
			return token, false, false, j
		}
		buf.WriteString(segment)
		segments++
		i += n
		if segUnknown {
			return buf.String(), true, false, i
		}
		j := i
		for j < limit && (rest[j] == ' ' || rest[j] == '\t') {
			j++
		}
		if j < limit && rest[j] == '+' {
			i = j + 1
			continue
		}
		if j < limit {
			if _, _, _, ok := dictStringSegment(rest[j:limit]); ok {
				i = j
				continue
			}
		}
		return buf.String(), false, true, i
	}
}

// isReadOnlyHTTPMethod reports whether method is a literal read-only
// method name.
func isReadOnlyHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

// bracketGlobIn reports whether s holds a bracket glob pattern, or a
// bracket class that runs past the scan bound and may still expand.
func bracketGlobIn(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '[' {
			if n, overflow := bracketGlobLen(s[i:]); n > 0 || overflow {
				return true
			}
		}
	}
	return false
}

// dictStringSegment reads one string literal at the start of s: a
// Python, JavaScript or JSON quoted string, with an optional Python
// prefix (f, r, b, u) or a JavaScript template literal. It returns
// the literal text and the bytes consumed. unknown reports an
// interpolation inside the string or a string that never closes.
func dictStringSegment(s string) (value string, n int, unknown, ok bool) {
	i := 0
	fString, raw := false, false
	for i < 2 && i < len(s) && strings.IndexByte("fFrRbBuU", s[i]) >= 0 {
		if s[i] == 'f' || s[i] == 'F' {
			fString = true
		}
		if s[i] == 'r' || s[i] == 'R' {
			raw = true
		}
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') || (s[i] == '`' && i > 0) {
		return "", 0, false, false
	}
	quote := s[i]
	quoteLen := 1
	if quote != '`' && i+2 < len(s) && s[i+1] == quote && s[i+2] == quote {
		quoteLen = 3
	}
	var buf strings.Builder
	j := i + quoteLen
	for j < len(s) {
		c := s[j]
		if c == '\\' && j+1 < len(s) {
			if raw {
				buf.WriteByte(c)
			}
			buf.WriteByte(s[j+1])
			j += 2
			continue
		}
		if quoteLen == 3 && j+2 < len(s) && s[j] == quote && s[j+1] == quote && s[j+2] == quote {
			return buf.String(), j + 3, unknown, true
		}
		if quoteLen == 1 && c == quote {
			return buf.String(), j + 1, unknown, true
		}
		if quote == '`' && c == '$' && j+1 < len(s) && s[j+1] == '{' {
			unknown = true
		}
		if fString && (c == '{' || c == '}') {
			if j+1 < len(s) && s[j+1] == c {
				buf.WriteByte(c)
				j += 2
				continue
			}
			unknown = true
		}
		buf.WriteByte(c)
		j++
	}
	return buf.String(), len(s), true, true
}

// escapedLineEnding reports whether s starts with an escaped line
// ending as written in a printf format or a script string: \r, \n,
// the doubled-backslash spellings, and the hex and octal forms.
func escapedLineEnding(s string) bool {
	for _, esc := range []string{`\r`, `\n`, `\\r`, `\\n`, `\x0d`, `\x0a`, `\x0D`, `\x0A`, `\015`, `\012`} {
		if strings.HasPrefix(s, esc) {
			return true
		}
	}
	return false
}

func textMatchesMutatingHTTP(text string) bool {
	return mutatingMethodFlagRe.MatchString(text) ||
		methodOverrideMutating(text) ||
		mutatingRawRequestLineRe.MatchString(text) ||
		mutatingBodyFlagRe.MatchString(text) ||
		curlShortBodyRe.MatchString(text) ||
		configFileTextMutating(text) ||
		mutatingScriptCallRe.MatchString(text) ||
		oneLinerNamesMutatingCall(text) ||
		scriptPositionalMethodMutatingShallow(text) ||
		httpieMutatingRe.MatchString(text)
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func extractShellCommandText(toolName string, input json.RawMessage, renderedText string) (string, bool) {
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	if renderedText != "" {
		return renderedText, true
	}
	if len(input) == 0 {
		return "", false
	}
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		if cmd := declaredFields(input).Command; cmd != "" {
			return cmd, true
		}
	case "shell_send":
		f := declaredFields(input)
		var parts []string
		enter := f.Submit
		for _, key := range f.Keys {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "enter", "return":
				enter = true
			}
		}
		if f.Text != "" {
			parts = append(parts, f.Text)
		}
		if enter {
			// The tool presses Enter after text, before hex/paste. Named keys
			// such as "enter" run in the same gap as submit.
			parts = append(parts, "\n")
		}
		if decoded := decodeDeclaredHex(f.Hex); decoded != "" {
			parts = append(parts, decoded)
		}
		if f.Paste != "" {
			parts = append(parts, f.Paste)
		}
		if len(parts) > 0 {
			// The tool sends text, then hex, then paste on the same input line
			// unless the fields themselves contain a newline. Joining with a
			// separator would turn "echo " + "curl ..." into two commands.
			return strings.Join(parts, ""), true
		}
	}
	return "", false
}

// wrappedCommand is one reading of a command line that starts with wrappers: the
// program, its arguments, and the words in front of it, which are the wrappers
// with their options and assignments, those from an env -S string included.
// text is the reading's own command text when it was converted from a
// program that carries its command as text (ssh, gdb, make), and
// commandText marks such a reading, including one whose invocation carried
// no explicit command and so has no host of its own.
type wrappedCommand struct {
	prog           string
	rest, wrappers []callWord
	// runnerShell reports that prog is the sh a runner reading supplied
	// for its command text, not a shell the source wrote. Its payload
	// is part of the same statement, so classifying it spends no
	// nesting depth: a watch at the depth boundary still reads as the
	// command it runs, where the synthetic sh spent the last level
	// and the payload was left unclassified.
	runnerShell bool
	// text is the reading rendered as a command line, set when a
	// wrapper or launcher supplied the command: the statement text
	// still holds their own options, whose values (a setenv note, a
	// session name, the loader's --argv0 value) are not the child's
	// flags, so flag checks read this instead. Host attribution
	// keeps the statement text. A command-text reading carries its
	// converted command text here instead, as the struct comment
	// above describes.
	text string
	// commandText marks a reading converted from ssh, gdb or make,
	// including one whose invocation carried no explicit command.
	commandText bool
	// progExpands reports that the program word holds a live
	// expansion, as opposed to quoted text that merely spells one.
	// An env -S ${NAME} the env process expands counts too: the
	// program is only known when it runs either way.
	progExpands bool
	// remote marks a command that runs on another filesystem (an
	// ssh remote command), so local printed files do not describe
	// the files it opens. Only its stdin crosses from here.
	remote bool
	// dir is the directory a converted gdb or make reading runs
	// in (its --cd or -C option), resolved against the caller's
	// directory by the caller; dirUnknown marks a directory only
	// known when the command runs.
	dir        string
	dirUnknown bool
}

// maxRunnerExpansions bounds how deeply runner command lines nest
// inside one another during one classification. A runner payload
// spends no shell nesting depth, so without a separate bound a long
// watch chain reparses the remaining command at every level and the
// work grows quadratically in its length. The bound is on nesting,
// not on the number of runner statements: a statement returns its
// expansion when its payload is classified, so runner statements
// side by side each expand on their own and only a chain nested
// past the bound is left unclassified. That remainder is incomplete
// classification, carried separately from a confirmed read: it
// needs a baseline and a lease like a possible mutation, and it
// records no baseline evidence.
const maxRunnerExpansions = 8

type runnerExpansionBudget struct {
	left int
}

func newRunnerExpansionBudget() *runnerExpansionBudget {
	return &runnerExpansionBudget{left: maxRunnerExpansions}
}

// enter takes one level of runner nesting for the classification of
// one payload. The returned function gives it back and must run
// when that classification returns, so sibling statements are not
// charged for it. ok is false when the nesting bound is already
// reached and the payload stays unclassified.
func (b *runnerExpansionBudget) enter() (done func(), ok bool) {
	if b == nil {
		return func() {}, true
	}
	if b.left <= 0 {
		return nil, false
	}
	b.left--
	return func() { b.left++ }, true
}

// queuedReading is one command line waiting to be unwrapped, with
// whether a launcher supplied it and the command text it was
// converted from, if any. A queued launcher reading (the second
// subcommand of a chained tmux sequence) must keep that mark:
// dequeued without it, its rendered text stays empty and its flag
// checks read the whole statement, where a launcher option value
// such as a window name can look like the child's flags.
type queuedReading struct {
	words      []callWord
	launcher   bool
	text       string
	remote     bool
	dir        string
	dirUnknown bool
}

// unwrapReadings returns every command the words may run. There is more than one
// when a wrapper has an option its table does not know, which may or may not
// take the next word as its value. The first reading takes such an option as a
// flag. incomplete reports that some readings were left out, so a caller that
// looks for a mutation has to assume there is one.
func unwrapReadings(words []callWord) (readings []wrappedCommand, incomplete bool) {
	for queue := []queuedReading{{words: words}}; len(queue) > 0; queue = queue[1:] {
		if len(readings) >= argvMaxWrapperCandidates {
			return readings, true
		}
		r, others, truncated := unwrapWrapperWords(queue[0])
		readings = append(readings, r)
		queue = append(queue, others...)
		incomplete = incomplete || truncated
	}
	return readings, incomplete
}

// braceTruncatedCount counts the truncated-expansion markers in words.
func braceTruncatedCount(words []callWord) int {
	n := 0
	for _, w := range words {
		if w.braceTruncated {
			n++
		}
	}
	return n
}

// braceTruncatedDropped reports whether a step that turned before
// into the after readings consumed a truncation marker along the
// way, as an option operand or as the command text itself. The
// omitted words the marker stands for were never read, so no
// reading built from the visible suffix is complete. A marker
// that survives into a reading is not dropped: that reading's
// own checks judge it, so an explicit read-only method or a
// proven offline mode behind a launcher keeps its verdict.
func braceTruncatedDropped(before []callWord, after ...[]callWord) bool {
	kept := 0
	for _, words := range after {
		kept += braceTruncatedCount(words)
	}
	return braceTruncatedCount(before) > kept
}

// unwrapWrapperWords returns the first reading of words, and the command lines
// the other readings start from. truncated reports that more were left out,
// including command text extraction that ran out of budget before producing
// any reading.
func unwrapWrapperWords(queued queuedReading) (cmd wrappedCommand, others []queuedReading, truncated bool) {
	words, text := queued.words, queued.text
	// Rendered text arrives as whitespace fragments with quote syntax
	// still on; regroup it into the argv the shell passes before any
	// dispatch, so a quoted tmux payload is one argument again.
	words = decodeRenderedWords(words)
	// prefix accumulates the wrapper words stripped so far, plus the
	// environment assignments a launcher supplies. Each word is
	// stripped once, so nested launchers stay linear: a bwrap reading
	// is a suffix of the argv it came from and is reused as is, never
	// copied into a rebuilt slice. A direct runner reading is an
	// unchanged suffix too, and the stripped runner words do not
	// become wrappers.
	var prefix []callWord
	launcher := queued.launcher
	remote := queued.remote
	dir, dirUnknown := queued.dir, queued.dirUnknown
	defer func() {
		cmd.wrappers = prefix
		cmd.runnerShell = len(words) > 0 && words[0].runnerShell
		cmd.progExpands = len(words) > 0 && (words[0].expands || words[0].envExpands)
		// A converted command text is the reading's own context
		// and wins over a wrapper or launcher rendering of the
		// same reading: the payload text is what the program
		// runs, quotes and all, where the rendering re-quotes
		// its words.
		cmd.text = text
		if cmd.text == "" && (launcher || len(prefix) > 0) {
			cmd.text = renderReadingText(cmd.prog, cmd.rest)
		}
		cmd.commandText = cmd.commandText || text != ""
		cmd.remote = remote
		cmd.dir = dir
		cmd.dirUnknown = dirUnknown
	}()
	for len(words) > 0 {
		if words[0].braceTruncated {
			// The program itself is among the omitted words,
			// so no reading of the retained suffix is complete.
			return wrappedCommand{rest: words}, others, true
		}
		if words[0].word != nil {
			// A brace group in command position expands before
			// the program runs: {curl,-d} URL runs curl with
			// -d, {echo,curl} -d URL only prints. Expand it
			// when the first word it produces is fixed text,
			// so the reading names the program that runs and
			// a truncated remainder stays marked in the rest.
			// A first word built at run time ({$CMD,curl},
			// {P*,curl}) keeps the unknown-program reading.
			// A group of implicit empty alternatives only
			// ({,}) produces no word, so the next word is
			// the program.
			if expanded, ok, braceTruncated := braceExpandedWords(words[0].word); ok {
				if len(expanded) == 0 {
					words = slices.Concat(appendBraceWords(nil, expanded, braceTruncated), words[1:])
					continue
				}
				if expanded[0].Value != "" && !expanded[0].expands {
					words = slices.Concat(appendBraceWords(nil, expanded, braceTruncated), words[1:])
					continue
				}
			}
		}
		if !words[0].Literal {
			if words[0].word != nil && len(words[0].word.Parts) == 1 {
				if lit, ok := words[0].word.Parts[0].(*syntax.Lit); ok && path.Base(lit.Value) == "[" {
					return wrappedCommand{prog: "[", rest: words[1:]}, others, truncated
				}
			}
			base, ok := programBase(words[0].word)
			if !ok {
				return wrappedCommand{rest: words}, others, truncated
			}
			return wrappedCommand{prog: base, rest: words[1:]}, others, truncated
		}
		prog := canonicalWrapperProg(path.Base(words[0].Value))
		rest := words[1:]
		if next, more, ok := runnerCommandReadings(prog, rest); ok {
			// The runner takes its command as text, or watch joins its
			// arguments into one, so the reading is the shell command
			// line it runs, in the shape the sh -c handling expects.
			// A truncation marker the runner consumed as an option
			// operand or as the command text itself leaves the
			// omitted words unread, so the visible suffix is not a
			// complete reading.
			truncated = truncated || more || braceTruncatedDropped(rest, next...)
			words = next[0]
			for _, other := range next[1:] {
				others = append(others, queuedReading{words: other, launcher: launcher, text: text, remote: remote, dir: dir, dirUnknown: dirUnknown})
			}
			continue
		} else if braceTruncatedCount(rest) > 0 {
			switch prog {
			case "su", "runuser", "script", "sg", "watch":
				// No fixed command was read, and the omitted
				// words may hold the command option and its
				// payload.
				truncated = true
			}
		}
		if next, ok := launcherCommandReadings(prog, rest); ok {
			// tmux and bwrap run a command of their own shape:
			// the reading is that command, and a chained tmux
			// sequence contributes one reading per subcommand.
			// The launcher's own words leave the prefix, except
			// its environment assignments, which the child
			// reads and host filtering must see by name. A
			// truncation marker consumed as a launcher option
			// operand (bwrap --chdir, a tmux session name)
			// leaves the omitted words, which hold the rest
			// of the options and the real child, unread: the
			// visible suffix is not a complete reading. A
			// marker that survives into a reading is that
			// child's to judge.
			var readings [][]callWord
			for _, reading := range next {
				readings = append(readings, reading.words, reading.env)
			}
			truncated = truncated || braceTruncatedDropped(rest, readings...)
			launcher = true
			prefix = append(prefix, next[0].env...)
			words = next[0].words
			for _, other := range next[1:] {
				if len(other.env) > 0 {
					// Carry the assignments into the
					// queued reading as an env prefix,
					// so its wrappers name them too.
					others = append(others, queuedReading{launcher: true, text: text, remote: remote, dir: dir, dirUnknown: dirUnknown, words: slices.Concat(
						[]callWord{{Value: "env", Literal: true}}, other.env, other.words)})
				} else {
					others = append(others, queuedReading{words: other.words, launcher: true, text: text, remote: remote, dir: dir, dirUnknown: dirUnknown})
				}
			}
			continue
		}
		if (prog == "bwrap" || prog == "tmux") && braceTruncatedCount(rest) > 0 {
			// No fixed command was read, and the omitted words
			// may hold the rest of the launcher options and
			// the command it runs.
			truncated = true
		}
		if next, cut, ok := commandTextReadings(prog, rest); ok || cut {
			// ssh, gdb and make carry their command as text:
			// the reading is that command, and several explicit
			// commands contribute one reading each. Truncation
			// counts even when extraction produced no reading,
			// so a discarded body cannot classify read-only.
			truncated = truncated || cut
			if ok {
				// A command converted inside a remote command
				// still runs there: ssh jump 'make ...' is
				// remote whatever make itself would be.
				for i := range next {
					next[i].remote = next[i].remote || remote
					next[i].launcher = next[i].launcher || launcher
					if next[i].dir == "" && !next[i].dirUnknown {
						next[i].dir, next[i].dirUnknown = dir, dirUnknown
					}
				}
				words, text, remote = next[0].words, next[0].text, next[0].remote
				dir, dirUnknown = next[0].dir, next[0].dirUnknown
				others = append(others, next[1:]...)
				continue
			}
		}
		if !isCommandWrapperName(prog) {
			return wrappedCommand{prog: prog, rest: rest, commandText: isCommandTextProg(prog)}, others, truncated
		}
		// A brace group in the wrapper's arguments expands
		// before the wrapper runs: sudo {-u,root,curl} passes
		// -u, root and curl, so the expanded words are wrapper
		// options and the wrapped command. Selecting the group
		// itself as the command candidate would expand it only
		// after stripping and read -u as the program.
		if expanded, changed := expandBraceCallWords(rest); changed {
			rest = expanded
			words = slices.Concat(words[:1], expanded)
		}
		switch prog {
		case "time":
			i := 0
			for i < len(rest) && rest[i].Literal && strings.HasPrefix(rest[i].Value, "-") {
				if rest[i].Value == "--" {
					i++
					break
				}
				i++
			}
			prefix = append(prefix, words[:1+i]...)
			words = rest[i:]
			continue
		case "busybox":
			if len(rest) == 0 || (rest[0].Literal && strings.HasPrefix(rest[0].Value, "-")) {
				return wrappedCommand{prog: prog, rest: rest}, others, truncated
			}
			prefix = append(prefix, words[:1]...)
			words = rest
			continue
		case "env":
			if split, ok := envSplitStringWords(rest); ok {
				// A marker consumed as the split string
				// itself leaves the command it held among
				// the omitted words.
				truncated = truncated || braceTruncatedDropped(rest, split)
				words = split
				continue
			}
		}
		candidates, more := wrappedCandidates(prog, rest)
		truncated = truncated || more
		for _, candidate := range candidates {
			// Stripping that consumes the truncation marker
			// as an option value leaves the wrapped command
			// itself among the omitted words, so the reading
			// is incomplete even when a candidate remains.
			if len(candidate) <= len(rest) && slices.ContainsFunc(rest[:len(rest)-len(candidate)], func(w callWord) bool { return w.braceTruncated }) {
				truncated = true
				break
			}
		}
		if len(candidates) == 0 {
			return wrappedCommand{prog: prog, rest: rest}, others, truncated
		}
		if stripped := len(words) - len(candidates[0]); stripped > 0 {
			prefix = append(prefix, words[:stripped]...)
		}
		words = candidates[0]
		for _, candidate := range candidates[1:] {
			others = append(others, queuedReading{
				words: candidate, launcher: launcher, text: text, remote: remote,
				dir: dir, dirUnknown: dirUnknown,
			})
		}
	}
	return wrappedCommand{}, others, truncated
}

// runnerCommandReadings returns the command lines a runner that takes its
// command as text may run: su, runuser and script with -c or --command, sg
// with its command after the group name, and watch without -x, which joins
// its remaining arguments with spaces and runs them through sh -c, so a
// quoted or compound command is one shell command line rather than an argv.
// runuser -u USER without -c runs its command directly, as a wrapper. The
// argv deny and ask rules already unwrap all of these (runnerMatchesArgv,
// sgMatchesArgv and the watch case in callMatchesArgv); without the same
// step here a mutating request behind one was classified read-only. ok is
// false when the runner runs no fixed command: an interactive su, a script
// typescript with no -c, or a command built at run time.
func runnerCommandReadings(prog string, rest []callWord) (next [][]callWord, truncated, ok bool) {
	switch prog {
	case "su", "runuser", "script":
		payload, shellArgs, direct, found, hasUser, blocked := runnerCommandPayload(prog, rest)
		if found {
			next = [][]callWord{shellCommandWords(payload, shellArgs...)}
			if len(direct) > 0 {
				next = append(next, direct)
			}
			return next, false, true
		}
		if len(direct) > 0 {
			return [][]callWord{direct}, false, true
		}
		if prog == "runuser" && hasUser && !blocked {
			candidates, more := stripOneWrapperCandidates(prog, rest)
			candidates = slices.DeleteFunc(candidates, func(c []callWord) bool { return len(c) == 0 })
			if len(candidates) > 0 {
				return candidates, more, true
			}
		}
	case "sg":
		if payload, found := sgCommandPayload(rest); found {
			return [][]callWord{shellCommandWords(payload)}, false, true
		}
	case "watch":
		candidates, more := wrappedCandidates(prog, rest)
		for _, candidate := range candidates {
			if len(candidate) == 0 {
				continue
			}
			if watchUsesExec(rest[:len(rest)-len(candidate)]) {
				next = append(next, candidate)
				continue
			}
			payload, _ := evalPayload(candidate)
			next = append(next, shellCommandWords(payload))
		}
		if len(next) > 0 {
			return next, more, true
		}
	}
	return nil, false, false
}

// shellCommandWords is the word slice for sh -c payload, the shape
// extractShellDashCParts reads. Args are the positional arguments the
// runner passes to the shell after the payload, kept alongside it so a
// target the payload reads as $1 is collected like a direct sh -c one.
func shellCommandWords(payload string, args ...callWord) []callWord {
	words := []callWord{
		{Value: "sh", Literal: true, runnerShell: true},
		{Value: "-c", Literal: true},
		{Value: payload, Literal: true},
	}
	return append(words, args...)
}

// runnerCommandPayload finds the effective -c or --command command line
// of a su, runuser or script invocation, with the positional arguments
// the shell receives after it. The option may follow the user name, and
// a repeated command option replaces the earlier one, so every word is
// scanned and the last command line wins, in separated, attached and
// long forms alike. A value-taking option consumes its value, so a
// shell or timing file named like the flag is not read as one. The
// positional words are the user name and then the shell arguments, in
// order wherever the options sit among them; script's positional word
// is its typescript file, not a shell argument. A -- ends the runner
// options: runuser then runs the rest directly and script reads it as
// the typescript, while su still passes the words after the user name
// to the shell, where a leading -c is the shell command, alone or in
// a flag bundle such as -lc. hasUser reports a runuser user option,
// which is what lets runuser run a command directly instead. direct
// is that direct reading when a command word follows the user option
// and a command option follows the command word: with non-permuting
// option parsing (POSIXLY_CORRECT) runuser stops at the command word
// and the later -c belongs to the command, while the default
// permuting parse takes it as the runner command, so both readings
// are returned and neither is assumed. blocked reports a command
// option whose effective payload is built at run time or missing, so
// the caller does not fall back to reading the invocation as a
// direct command beyond the direct reading above.
func runnerCommandPayload(prog string, args []callWord) (payload string, shellArgs, direct []callWord, found, hasUser, blocked bool) {
	spec := wrapperSpecs[prog]
	var positionals []callWord
	commandSeen := false
	firstDirect := -1
	i := 0
	setPayload := func(word *callWord) {
		commandSeen = true
		if firstDirect >= 0 && direct == nil {
			direct = args[firstDirect:]
		}
		if word != nil && word.Literal {
			payload, found, blocked = word.Value, true, false
			payload, i = joinQuotedPayloadFragments(payload, args, i)
		} else {
			payload, found, blocked = "", false, true
		}
	}
scan:
	for ; i < len(args); i++ {
		if !args[i].Literal {
			if prog == "runuser" && hasUser && firstDirect < 0 {
				firstDirect = i
			}
			positionals = append(positionals, args[i])
			continue
		}
		tok := args[i].Value
		switch {
		case tok == "--":
			if prog == "su" {
				positionals = append(positionals, args[i+1:]...)
			}
			break scan
		case tok == "-":
			// A login shell flag, not the user name.
		case strings.HasPrefix(tok, "--"):
			name, val, hasVal := strings.Cut(tok[2:], "=")
			switch {
			case name == "command" || name == "session-command":
				if hasVal {
					setPayload(&callWord{Value: val, Literal: true})
				} else if i+1 < len(args) {
					i++
					setPayload(&args[i])
				} else {
					setPayload(nil)
				}
			default:
				hasUser = hasUser || name == "user"
				if !hasVal && spec.longArg[name] {
					i++
				}
			}
		case strings.HasPrefix(tok, "-"):
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if ch == 'c' {
					if j+1 < len(tok) {
						setPayload(&callWord{Value: tok[j+1:], Literal: true})
					} else if i+1 < len(args) {
						i++
						setPayload(&args[i])
					} else {
						setPayload(nil)
					}
					break
				}
				if strings.IndexByte(spec.shortArg, ch) >= 0 {
					hasUser = hasUser || ch == 'u'
					if j+1 == len(tok) {
						i++
					}
					break
				}
			}
		default:
			if prog == "runuser" && hasUser && firstDirect < 0 {
				firstDirect = i
			}
			positionals = append(positionals, args[i])
		}
	}
	if prog == "su" && !commandSeen && len(positionals) >= 2 &&
		positionals[1].Literal && shellFlagBundleHasC(positionals[1].Value) {
		// The -c reached the shell itself, past a --: su -- root -c
		// command, or in a bundle such as su -- root -lc command.
		// The words after the payload are its arguments.
		commandSeen = true
		if len(positionals) >= 3 && positionals[2].Literal {
			payload, found, blocked = positionals[2].Value, true, false
			var consumed int
			payload, consumed = joinQuotedPayloadFragments(payload, positionals, 2)
			shellArgs = positionals[consumed+1:]
		} else {
			payload, found, blocked = "", false, true
		}
		return payload, shellArgs, nil, found, hasUser, blocked
	}
	if !found {
		return "", nil, direct, false, hasUser, blocked
	}
	switch prog {
	case "runuser":
		if hasUser {
			shellArgs = positionals
		} else if len(positionals) > 0 {
			shellArgs = positionals[1:]
		}
	case "su":
		if len(positionals) > 0 {
			shellArgs = positionals[1:]
		}
	}
	return payload, shellArgs, direct, true, hasUser, false
}

// shellFlagBundleHasC reports whether a shell flag word carries -c,
// alone or in a short-option bundle such as -lc, the rule
// extractShellDashCParts applies to a shell the source wrote.
func shellFlagBundleHasC(tok string) bool {
	return strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") &&
		strings.ContainsRune(tok[1:], 'c')
}

// joinQuotedPayloadFragments rejoins a quoted command line that the
// word splitter spread over several words, as a find -exec child
// arrives: the payload word at args[i] opens a quote that only a
// later word closes, and the words between are part of the payload,
// not runner options or positional arguments. It returns the joined
// payload and the index of its last fragment. A payload that does not
// start with a quote is already one word and is returned unchanged,
// so a command line with an unmatched quote inside it keeps the
// shell arguments that follow it. A word the shell parser already
// bounded is likewise one argument, however its decoded text reads,
// and so is a word env -S already split and decoded: only raw,
// whitespace-split words (a find -exec child) can be fragments of one
// quoted payload. For an attached command option args[i] is the
// option word itself, which carries the same parsed boundary.
func joinQuotedPayloadFragments(payload string, args []callWord, i int) (string, int) {
	if i >= 0 && i < len(args) && (args[i].word != nil || args[i].bounded) {
		return payload, i
	}
	trimmed := strings.TrimSpace(payload)
	if !strings.HasPrefix(trimmed, "'") && !strings.HasPrefix(trimmed, `"`) &&
		!strings.HasPrefix(trimmed, "$'") && !strings.HasPrefix(trimmed, `$"`) {
		return payload, i
	}
	// Track the quote state as fragments arrive and accumulate them
	// in a builder: rescanning and recopying the joined payload for
	// every fragment made a long unclosed payload quadratic. The
	// scan is escape-aware, so an escaped quote neither opens nor
	// closes one and the words after it stay runner options, which
	// keeps a repeated command option effective.
	var joined strings.Builder
	joined.WriteString(payload)
	var quotes quoteScanner
	quotes.scan(payload)
	for quotes.open != 0 && i+1 < len(args) {
		i++
		joined.WriteByte(' ')
		joined.WriteString(args[i].Value)
		quotes.scan(args[i].Value)
	}
	return joined.String(), i
}

// sgCommandPayload finds the command line of an sg invocation: sg [-] group
// [-c] command, which sg runs through sh -c with or without the flag. Words
// after the first command word are joined the way the shell receives them.
func sgCommandPayload(args []callWord) (string, bool) {
	i := 0
	if i < len(args) && args[i].Literal && args[i].Value == "-" {
		i++
	}
	if i >= len(args) {
		return "", false
	}
	i++ // group name, fixed or built at run time
	if i >= len(args) || !args[i].Literal {
		return "", false
	}
	if tok := args[i].Value; tok == "-c" {
		if i+1 < len(args) && args[i+1].Literal {
			payload, _ := joinQuotedPayloadFragments(args[i+1].Value, args, i+1)
			return payload, true
		}
		return "", false
	} else if strings.HasPrefix(tok, "-c") {
		payload, _ := joinQuotedPayloadFragments(tok[2:], args, i)
		return payload, true
	}
	payload, opaque := evalPayload(args[i:])
	if opaque && len(args[i:]) == 1 {
		return "", false
	}
	return payload, true
}

// renderReadingText renders one reading as a command line for the flag
// checks: the program and its arguments, each quoted when it holds
// anything a shell would split or expand, so a payload word with spaces
// stays one word and a flag spelled inside a value stays a value. A
// word built at run time keeps an expansion marker (see
// renderReadingWord), so a value only the shell knows, such as the
// method in a wrapped find or parallel child (curl -X "$METHOD"),
// still reads as unknown when the rendered child is classified,
// instead of as the literal text the quoting would make of it.
func renderReadingText(prog string, rest []callWord) string {
	parts := make([]string, 0, len(rest)+1)
	parts = append(parts, shellQuoteReadingWord(prog))
	for _, w := range rest {
		parts = append(parts, renderReadingWord(w, httpieClientProgs[strings.ToLower(wrapperProgramBase(prog))]))
	}
	return strings.Join(parts, " ")
}

// renderReadingWord renders one argument of a reading. A fixed word
// is quoted as written, so quoted text that merely spells an
// expansion ('$METHOD', 'P*') stays literal. A word with a live
// expansion, or one the parser left non-literal, renders as its
// fixed text (the whole decoded word, or the literal prefix of a
// parsed word, which keeps an attached option such as -d"$BODY" or
// --data="$BODY" visible to the flag checks) followed by an opaque
// expansion in the same word. The placeholder carries the unknown
// remainder without spelling the original expansion back into a
// command line the classifier reparses, and it keeps the word one
// argument, so a flag inside a value stays a value. The exception is
// an HTTPie word whose expansion reaches the program as several
// words (unquoted, or a quoted $@ or ${a[@]}): its placeholder
// stays unquoted, so the reparsed child keeps the split
// and the fixed query or header prefix does not exempt the extra
// items the split can add.
func renderReadingWord(w callWord, httpie bool) string {
	if w.Literal && !w.expands && !w.envExpands {
		return shellQuoteReadingWord(w.Value)
	}
	v := w.Value
	if !w.Literal {
		v = wordPrefix(w)
	}
	if httpie && (w.splits || (w.word != nil && syntaxWordSplits(w.word.Parts))) {
		return shellQuoteReadingWord(v) + `$__opaque`
	}
	return shellQuoteReadingWord(v) + `"$__opaque"`
}

func shellQuoteReadingWord(v string) string {
	if v == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte("_@%+=:,./-", c) >= 0 {
			continue
		}
		safe = false
		break
	}
	if safe {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// wrappedCandidates is stripOneWrapperCandidates for a wrapper that also reads
// options after an assignment: sudo A=1 -u root id.
func wrappedCandidates(prog string, args []callWord) (out [][]callWord, truncated bool) {
	out, truncated = stripOneWrapperCandidates(prog, args)
	for i := 0; wrapperSpecs[prog].skipAssigns && i < len(out); {
		if !isWrapperOption(prog, out[i][0]) {
			i++
			continue
		}
		next, more := stripOneWrapperCandidates(prog, out[i])
		out = slices.Replace(out, i, i+1, next...)
		truncated = truncated || more
		if len(out) > argvMaxWrapperCandidates {
			return out[:argvMaxWrapperCandidates], true
		}
	}
	return out, truncated
}

// isWrapperOption reports whether stripOneWrapperCandidates reads w as an option
// of prog. A bare "-" is one only for env.
func isWrapperOption(prog string, w callWord) bool {
	if w.Value == "-" {
		return w.Literal && wrapperSpecs[prog].allowBareMin
	}
	return w.Literal && strings.HasPrefix(w.Value, "-")
}

// envSplitStringWords returns the command line that env -S/--split-string
// builds: env itself, the options before the string (--argv0 may name a host),
// the words of the string, then the arguments after it. env
// reads its own options and assignments from the string too, so the result
// starts with env again. ok is false when args carry no fixed split string.
func envSplitStringWords(args []callWord) (words []callWord, ok bool) {
	spec := wrapperSpecs["env"]
	for i := 0; i < len(args) && args[i].Literal; i++ {
		before, tok := args[:i], args[i].Value
		if tok == "--" || !strings.HasPrefix(tok, "-") {
			return nil, false
		}
		text, attached, found := "", false, false
		if name, isLong := strings.CutPrefix(tok, "--"); isLong {
			name, text, attached = strings.Cut(name, "=")
			if name == "help" || name == "version" {
				return nil, false
			}
			found = name == "split-string"
			if !found && !attached && spec.longArg[name] {
				i++
			}
		} else if j := strings.IndexAny(tok, "S"+spec.shortArg); j > 0 {
			// The first option in a bundle that takes a value takes the rest
			// of the word, or the next word when nothing is left.
			text, attached = tok[j+1:], j+1 < len(tok)
			found = tok[j] == 'S'
			if !found && !attached {
				i++
			}
		}
		if !found {
			continue
		}
		if !attached {
			i++
			if i >= len(args) || !args[i].Literal {
				return nil, false
			}
			text = args[i].Value
		}
		env := []callWord{{Value: "env", Literal: true}}
		return slices.Concat(env, before, splitStringWords(text), args[i+1:]), true
	}
	return nil, false
}

// splitStringWords splits text by the rules of GNU env -S. They differ from the
// shell's: operators are plain text, \_ is a blank, \n and the like are
// characters of the word, \c drops the rest and a # that starts a word begins a
// comment. A word env expands ${NAME} in is not
// literal, except one with blanks: that is a payload such as sh -c's, which has
// to stay readable.
func splitStringWords(text string) []callWord {
	var words []callWord
	var sb strings.Builder
	inWord, expands := false, false
	flush := func() {
		if inWord {
			v := sb.String()
			literal := !expands || strings.ContainsAny(v, " \t\n")
			words = append(words, callWord{Value: v, Literal: literal, AssignLike: hasAssignPrefix(v), envExpands: expands, bounded: true})
		}
		sb.Reset()
		inWord, expands = false, false
	}
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && i+1 < len(text):
			i++
			e := text[i]
			switch {
			case quote == '\'' && e != '\\' && e != '\'':
				sb.WriteByte('\\')
				sb.WriteByte(e)
			case quote == 0 && e == '_':
				flush()
				continue
			case quote == 0 && e == 'c':
				flush()
				return words
			case strings.IndexByte("_fnrtv", e) >= 0:
				sb.WriteByte(" \f\n\r\t\v"[strings.IndexByte("_fnrtv", e)])
			default:
				sb.WriteByte(e)
			}
			inWord = true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			inWord = true
		case quote == 0 && strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			flush()
		case quote == 0 && c == '#' && !inWord:
			return words
		default:
			if quote != '\'' && strings.HasPrefix(text[i:], "${") {
				expands = true
			}
			sb.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return words
}

// adbShellRemoteWords parses adb global flags and reports whether the command
// is an adb shell/exec-out invocation along with its remote command arguments.
func adbShellRemoteWords(args []callWord) (isShell bool, remote []callWord) {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			break
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		switch tok {
		case "-s", "-t", "-H", "-P", "-L", "--one-device":
			i = min(i+2, len(args))
			continue
		case "-a", "-d", "-e", "-v", "--version":
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// Attached value forms like -semulator-5554 or --one-device=foo.
			i++
			continue
		}
		break
	}
	if i >= len(args) || !args[i].Literal {
		return false, nil
	}
	sub := args[i].Value
	if sub != "shell" && sub != "exec-out" {
		return false, nil
	}
	j := i + 1
	for j < len(args) && args[j].Literal {
		tok := args[j].Value
		if tok == "--" {
			j++
			break
		}
		if tok == "-e" {
			j = min(j+2, len(args))
			continue
		}
		if tok == "-n" || tok == "-T" || tok == "-t" || tok == "-x" {
			j++
			continue
		}
		break
	}
	return true, args[min(j, len(args)):]
}

func isDirectAndroidCommand(prog string, args []callWord) bool {
	if len(args) == 0 || !args[0].Literal {
		return false
	}
	switch prog {
	case "am":
		return androidAMSubcmds[args[0].Value]
	case "content":
		return androidContentSubcmds[args[0].Value]
	default:
		return false
	}
}

func extractShellDashCPayload(prog string, args []callWord) (string, bool) {
	payload, _, ok := extractShellDashCParts(prog, args)
	return payload, ok
}

// extractShellDashCParts also returns the index of the payload
// argument in args, so the caller can tell the words supplied to the
// nested shell (the $0 name and positional arguments after the
// payload) from the payload text itself.
func extractShellDashCParts(prog string, args []callWord) (string, int, bool) {
	if !isShellWrapper(prog) {
		return "", -1, false
	}
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			return "", -1, false
		}
		tok := args[i].Value
		if tok == "--" {
			return "", -1, false
		}
		if !strings.HasPrefix(tok, "-") {
			return "", -1, false
		}
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) && args[i+1].Literal {
				// In a find or parallel child the quoted
				// payload arrives split over raw words:
				// rejoin it, or only its first fragment
				// is classified and the request is missed.
				// The index returned is the last payload
				// word, so fragments are not read as the
				// positional arguments after it.
				payload, next := quotedWordText(args, i+1)
				return payload, next - 1, true
			}
			return "", -1, false
		}
		if _, ok := strings.CutPrefix(tok, "--command="); ok {
			payload, next := attachedOptionText(args, i, len("--command="))
			return payload, next - 1, true
		}
		if tok == "-o" || tok == "-O" {
			i++
			continue
		}
		// Combined short flags like -ec or -lc.
		if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'c') {
			if i+1 < len(args) && args[i+1].Literal {
				payload, next := quotedWordText(args, i+1)
				return payload, next - 1, true
			}
			return "", -1, false
		}
	}
	return "", -1, false
}

func extractEvalPayload(prog string, args []callWord) (string, bool) {
	if prog != "eval" || len(args) == 0 {
		return "", false
	}
	if args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(args))
	for _, w := range args {
		if w.Literal {
			parts = append(parts, w.Value)
		} else if w.word != nil {
			parts = append(parts, renderWordUnquotedShallow(w.word))
		}
	}
	payload := strings.TrimSpace(strings.Join(parts, " "))
	if payload == "" {
		return "", false
	}
	return payload, true
}

func unescapeBashDblQuoteLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"', '\\', '$', '`':
				sb.WriteByte(s[i+1])
				i++
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func renderWordUnquotedShallow(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	printer := syntax.NewPrinter()
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			continue
		case *syntax.DblQuoted:
			for _, qp := range p.Parts {
				switch q := qp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					continue
				case *syntax.Lit:
					sb.WriteString(unescapeBashDblQuoteLit(q.Value))
				default:
					_ = printer.Print(&sb, qp)
				}
			}
		case *syntax.SglQuoted:
			sb.WriteString(p.Value)
		default:
			_ = printer.Print(&sb, part)
		}
	}
	return sb.String()
}

func renderWordShallow(w *syntax.Word) string {
	return renderWordSubst(w, "")
}

// printWordText is one echo or printf argument as the shell hands
// it to the command: the decoded literal, or the unquoted rendering
// of an expanding word, whose variable references stay visible for
// the dependency tracking that accompanies the printed output.
func printWordText(w callWord) string {
	if w.Literal {
		return w.Value
	}
	if w.word != nil {
		return renderWordUnquotedShallow(w.word)
	}
	return w.Value
}

// decodePrintEscapes interprets the backslash escapes echo -e,
// printf formats and printf %b arguments carry. An escape neither
// command defines keeps its backslash, as echo -e leaves it. A \c
// stops output for the whole invocation, not just this string, so
// terminated reports it and the caller prints nothing further.
func decodePrintEscapes(s string) (string, bool) {
	if !strings.ContainsRune(s, '\\') {
		return s, false
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'c':
			// echo -e and printf %b stop output here.
			return sb.String(), true
		case 'e', 'E':
			sb.WriteByte(0x1b)
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case '\\':
			sb.WriteByte('\\')
		case 'x':
			v, n := 0, 0
			for n < 2 && i+1 < len(s) {
				d, ok := hexDigit(s[i+1])
				if !ok {
					break
				}
				v, n = v*16+d, n+1
				i++
			}
			if n == 0 {
				sb.WriteString(`\x`)
			} else {
				sb.WriteByte(byte(v))
			}
		case '0':
			v, n := 0, 0
			for n < 3 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' {
				v, n = v*8+int(s[i+1]-'0'), n+1
				i++
			}
			sb.WriteByte(byte(v))
		default:
			sb.WriteByte('\\')
			sb.WriteByte(s[i])
		}
	}
	return sb.String(), false
}

func hexDigit(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// printedStdout constructs what an echo or printf invocation
// writes to stdout, rather than joining its arguments: printf
// '%s\n' 'curl ...' prints the curl command, not the format, and
// echo -n prints its operands with no trailing newline and no -n.
// The constructed output is what a later pipeline stage runs or
// sends and what a redirected file holds, so it is the text every
// consumer classification reads. printf formats are reused while
// arguments remain, %b interprets escapes in its argument, and a
// conversion with no argument left prints its empty or zero form.
// Field-width padding is constructed only up to the retained-text
// cap: a width like %16777216s must not allocate its full padding
// before the retained copy is capped, so padding past the cap is
// dropped, the budget records the overflow, and the text after the
// padding still prints so its hosts are read. A nil budget bounds
// the padding the same way without recording overflow, for a print
// whose output no consumer retains.
func printedStdout(prog string, rest []callWord, budget *retainedTextBudget) string {
	if prog == "echo" {
		noNewline, escapes := false, false
		i := 0
		for ; i < len(rest); i++ {
			tok := printWordText(rest[i])
			if len(tok) < 2 || tok[0] != '-' {
				break
			}
			flags := tok[1:]
			valid := true
			for j := 0; j < len(flags); j++ {
				if strings.IndexByte("neE", flags[j]) < 0 {
					valid = false
					break
				}
			}
			if !valid {
				break
			}
			for j := 0; j < len(flags); j++ {
				switch flags[j] {
				case 'n':
					noNewline = true
				case 'e':
					escapes = true
				case 'E':
					escapes = false
				}
			}
		}
		var parts []string
		for _, w := range rest[i:] {
			parts = append(parts, printWordText(w))
		}
		out := strings.Join(parts, " ")
		if escapes {
			decoded, terminated := decodePrintEscapes(out)
			if terminated {
				// \c stops echo here, trailing
				// newline included.
				return decoded
			}
			out = decoded
		}
		if !noNewline {
			out += "\n"
		}
		return out
	}
	// printf: the first operand is the format, after an optional
	// --. printf -v assigns instead of printing and never
	// reaches here.
	args := rest
	if len(args) > 0 && printWordText(args[0]) == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	format := printWordText(args[0])
	operands := make([]string, 0, len(args)-1)
	for _, w := range args[1:] {
		operands = append(operands, printWordText(w))
	}
	var sb strings.Builder
	next := 0
	for round := 0; ; round++ {
		consumed := 0
		for i := 0; i < len(format); i++ {
			if format[i] != '%' {
				// Copy the literal run, decoding
				// its escapes as printf does.
				j := i
				for j < len(format) && format[j] != '%' {
					j++
				}
				decoded, terminated := decodePrintEscapes(format[i:j])
				sb.WriteString(decoded)
				if terminated {
					return sb.String()
				}
				i = j - 1
				continue
			}
			if i+1 >= len(format) {
				sb.WriteByte('%')
				break
			}
			if format[i+1] == '%' {
				sb.WriteByte('%')
				i++
				continue
			}
			// Flags, width and precision precede the
			// conversion letter; a * width or precision
			// consumes an argument of its own.
			j := i + 1
			for j < len(format) && strings.IndexByte("-+ #0'", format[j]) >= 0 {
				j++
			}
			width := ""
			if j < len(format) && format[j] == '*' {
				if next < len(operands) {
					width = operands[next]
					next++
					consumed++
				}
				j++
			} else {
				for j < len(format) && format[j] >= '0' && format[j] <= '9' {
					width += string(format[j])
					j++
				}
			}
			precision := ""
			if j < len(format) && format[j] == '.' {
				j++
				if j < len(format) && format[j] == '*' {
					if next < len(operands) {
						precision = operands[next]
						next++
						consumed++
					}
					j++
				} else {
					for j < len(format) && format[j] >= '0' && format[j] <= '9' {
						precision += string(format[j])
						j++
					}
				}
			}
			if j >= len(format) {
				sb.WriteString(format[i:])
				break
			}
			conv := format[j]
			arg := ""
			if next < len(operands) {
				arg = operands[next]
				next++
				consumed++
			}
			rendered, terminated := formatPrintArg(conv, arg, precision)
			if w, err := strconv.Atoi(width); err == nil && len(rendered) < w {
				pad := w - len(rendered)
				if room := maxRetainedTextBytes - sb.Len() - len(rendered); pad > room {
					pad = max(room, 0)
					if budget != nil {
						budget.overflow = true
					}
				}
				sb.WriteString(strings.Repeat(" ", pad))
			}
			sb.WriteString(rendered)
			if terminated {
				return sb.String()
			}
			i = j
		}
		if next >= len(operands) {
			break
		}
		if consumed == 0 {
			// A format with no conversion is reused
			// once per remaining argument.
			next++
		}
		if round > len(operands)+1 {
			break
		}
	}
	return sb.String()
}

// formatPrintArg renders one printf conversion, without its
// field-width padding, which the caller bounds. String forms keep
// the argument text a script or request consumer reads; numeric
// forms render the number when the argument is one, and the zero
// form printf prints for a missing or non-numeric argument.
// terminated reports a %b argument whose \c stops the whole
// printf invocation after this conversion.
func formatPrintArg(conv byte, arg, precision string) (string, bool) {
	var out string
	terminated := false
	switch conv {
	case 's':
		out = arg
	case 'b':
		out, terminated = decodePrintEscapes(arg)
	case 'q':
		out = shellQuotePrintArg(arg)
	case 'c':
		if arg != "" {
			out = arg[:1]
		}
	case 'd', 'i', 'u', 'x', 'X', 'o':
		if n, err := strconv.ParseInt(strings.TrimSpace(arg), 0, 64); err == nil {
			out = fmt.Sprintf("%"+string(conv), n)
		} else {
			out = "0"
		}
	case 'f', 'F', 'e', 'E', 'g', 'G', 'a', 'A':
		if f, err := strconv.ParseFloat(strings.TrimSpace(arg), 64); err == nil {
			out = fmt.Sprintf("%"+string(conv), f)
		} else {
			out = "0"
		}
	default:
		// A conversion printf does not define prints
		// literally in GNU printf's error path and
		// consumes its argument; keep the spelling so
		// no request text is invented.
		out = "%" + string(conv)
	}
	switch conv {
	case 's', 'b', 'q':
		if p, err := strconv.Atoi(precision); err == nil && p >= 0 && len(out) > p {
			out = out[:p]
		}
	}
	return out, terminated
}

// shellQuotePrintArg renders a printf %q argument as the shell
// quotes it: one word that re-reads as the argument itself, so a
// printed command line fed to a shell runs no command the quoting
// folded into a single word. Safe words print as they are, other
// printable text backslash-escapes each unsafe byte, and control
// or non-ASCII bytes take the $'...' form printf uses for them.
func shellQuotePrintArg(arg string) string {
	if arg == "" {
		return "''"
	}
	for i := 0; i < len(arg); i++ {
		if arg[i] < 0x20 || arg[i] >= 0x7f {
			var sb strings.Builder
			sb.WriteString("$'")
			for j := 0; j < len(arg); j++ {
				switch arg[j] {
				case '\\':
					sb.WriteString(`\\`)
				case '\'':
					sb.WriteString(`\'`)
				case '\a':
					sb.WriteString(`\a`)
				case '\b':
					sb.WriteString(`\b`)
				case '\f':
					sb.WriteString(`\f`)
				case '\n':
					sb.WriteString(`\n`)
				case '\r':
					sb.WriteString(`\r`)
				case '\t':
					sb.WriteString(`\t`)
				case '\v':
					sb.WriteString(`\v`)
				default:
					if arg[j] < 0x20 || arg[j] >= 0x7f {
						fmt.Fprintf(&sb, `\%03o`, arg[j])
					} else {
						sb.WriteByte(arg[j])
					}
				}
			}
			sb.WriteByte('\'')
			return sb.String()
		}
	}
	var sb strings.Builder
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		safe := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("-_./:=+@%", c) >= 0 ||
			(c == '#' || c == '~') && i > 0
		if !safe {
			sb.WriteByte('\\')
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// renderWordSubst renders a word with subst in place of each command or process
// substitution.
func renderWordSubst(w *syntax.Word, subst string) string {
	if w == nil {
		return ""
	}
	printer := syntax.NewPrinter()
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			sb.WriteString(subst)
		case *syntax.DblQuoted:
			sb.WriteByte('"')
			for _, qp := range p.Parts {
				switch qp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					sb.WriteString(subst)
				default:
					_ = printer.Print(&sb, qp)
				}
			}
			sb.WriteByte('"')
		default:
			_ = printer.Print(&sb, part)
		}
	}
	return sb.String()
}

func renderStmtShallow(stmt *syntax.Stmt) string {
	return renderStmtSubst(stmt, "")
}

func renderStmtSubst(stmt *syntax.Stmt, subst string) string {
	if stmt == nil {
		return ""
	}
	var parts []string
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		for _, a := range call.Assigns {
			if a.Name != nil && a.Value != nil {
				parts = append(parts, a.Name.Value+"="+renderWordSubst(a.Value, subst))
			}
		}
		for _, w := range call.Args {
			parts = append(parts, renderWordSubst(w, subst))
		}
	}
	for _, r := range stmt.Redirs {
		if w := redirInlineWord(r); w != nil {
			parts = append(parts, renderWordSubst(w, subst))
		}
	}
	return strings.Join(parts, " ")
}

func extractHostsFromText(text string, addHost func(string)) {
	if text == "" {
		return
	}
	var l targetList
	l.scan(text)
	for _, t := range l.targets {
		addHost(t.Host)
	}
	for _, raw := range scriptURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			addHost(u.Hostname())
		}
	}
}

func joinRemoteWords(words []callWord) string {
	parts := make([]string, 0, len(words))
	for _, w := range words {
		if w.Literal {
			parts = append(parts, w.Value)
		} else if w.word != nil {
			parts = append(parts, renderWordShallow(w.word))
		}
	}
	return strings.Join(parts, " ")
}

// adbShellHTTPAction inspects the remote command passed to `adb shell` /
// `adb exec-out`. Android device commands (am, content, pm, dumpsys, logcat,
// etc.) are not HTTP actions; only explicit HTTP/script clients invoked inside
// the device shell (e.g. `adb shell "curl -X POST ..."`) are classified.
// httpClient reports whether such a client runs at all, even when its
// host comes from a variable and no host is collected here. A local-only
// HTTPie request (--offline, xh --curl/--curl-long) sends nothing, so it contributes
// neither a host nor a mutation.
func adbShellHTTPAction(remoteWords []callWord, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool, httpClient bool) {
	if len(remoteWords) == 0 {
		return nil, false, false
	}
	remoteCmd := joinRemoteWords(remoteWords)
	if strings.TrimSpace(remoteCmd) == "" {
		return nil, false, false
	}
	if depth > 3 {
		// The nesting depth ran out with command text still
		// unclassified. That is not a read-only verdict, so it
		// fails closed as a possible mutation of the hosts named.
		var out []string
		extractHostsFromText(remoteCmd, func(h string) { out = append(out, h) })
		return out, true, true
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(remoteCmd), "")
	if err != nil {
		// Unparseable inner shell (e.g. unmatched quotes in a deeplink URI):
		// only treat as HTTP if the first token is an HTTP/script client.
		readings, incomplete := unwrapReadings(remoteWords)
		if incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool { return adbRemoteHTTPClients[r.prog] }) {
			var out []string
			extractHostsFromText(remoteCmd, func(h string) { out = append(out, h) })
			return out, incomplete || textMatchesMutatingHTTP(remoteCmd), true
		}
		return nil, false, false
	}
	var outHosts []string
	syntax.Walk(f, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, incomplete := androidRemoteReadings(words)
		if incomplete {
			mutating, httpClient = true, true
			extractHostsFromText(renderStmtShallow(stmt), func(h string) { outHosts = append(outHosts, h) })
		}
		for _, r := range readings {
			prog, rest := r.prog, r.rest
			payload, ok := extractShellDashCPayload(prog, rest)
			if !ok {
				payload, ok = extractEvalPayload(prog, rest)
			}
			if ok {
				// A runner-supplied shell is part of the same
				// statement, so it spends no nesting depth and
				// charges the shared runner budget instead, as
				// in readingMutatesHTTP. Past that budget the
				// payload stays unclassified and fails closed.
				payloadDepth := depth + 1
				done := func() {}
				if r.runnerShell {
					payloadDepth = depth
					var entered bool
					done, entered = budget.enter()
					if !entered {
						mutating, httpClient = true, true
						extractHostsFromText(payload, func(h string) { outHosts = append(outHosts, h) })
						continue
					}
				}
				subHosts, subMut, subClient := adbShellHTTPAction([]callWord{{Value: payload, Literal: true}}, payloadDepth, budget)
				done()
				outHosts = append(outHosts, subHosts...)
				if subMut {
					mutating = true
				}
				if subClient {
					httpClient = true
				}
				continue
			}
			if adbRemoteHTTPClients[prog] {
				if httpieClientProgs[strings.ToLower(prog)] && httpieLocalOnly(strings.ToLower(prog), rest) {
					continue
				}
				httpClient = true
				rendered := renderStmtShallow(stmt)
				if r.commandText && r.text != "" {
					// The converted command names its own host
					// and flags; the adb statement around it is
					// not its syntax.
					extractHostsFromText(r.text, func(h string) { outHosts = append(outHosts, h) })
					if commandMatchesMutatingHTTPTexts(prog, rest, r.text, r.text, r.text, nil, depth, budget) {
						mutating = true
					}
				} else if keptWords, _, stdinDataOnly, filtered := filterHTTPClientHostWords(prog, rest); filtered && len(readings) == 1 && !incomplete {
					parts := make([]string, 0, len(call.Assigns)+len(r.wrappers)+len(keptWords)+1)
					for _, a := range call.Assigns {
						if s := renderAssignSegment(a); s != "" {
							parts = append(parts, s)
						}
					}
					for _, w := range r.wrappers {
						if s := renderCallWordHostText(w); s != "" {
							parts = append(parts, s)
						}
					}
					if prog != "" {
						parts = append(parts, prog)
					}
					for _, w := range keptWords {
						if s := renderCallWordHostText(w); s != "" {
							parts = append(parts, s)
						}
					}
					if !stdinDataOnly && stmt != nil {
						for _, redir := range stmt.Redirs {
							if w := redirInlineWord(redir); w != nil {
								if s := renderWordShallow(w); s != "" {
									parts = append(parts, s)
								}
							}
						}
					}
					extractHostsFromText(strings.Join(parts, " "), func(h string) { outHosts = append(outHosts, h) })
				} else {
					extractHostsFromText(rendered, func(h string) { outHosts = append(outHosts, h) })
				}
				if !(r.commandText && r.text != "") {
					flagText := rendered
					if r.text != "" {
						flagText = r.text
					}
					if commandMatchesMutatingHTTPTexts(prog, rest, rendered, flagText, rendered, stmt, depth, budget) {
						mutating = true
					}
				}
			}
		}
		return true
	})
	return outHosts, mutating, httpClient
}

// androidRemoteReadings is unwrapReadings for a command inside `adb shell`: it
// also steps past su and run-as to find the executed binary.
func androidRemoteReadings(words []callWord) (out []wrappedCommand, incomplete bool) {
	readings, incomplete := unwrapReadings(words)
	for _, r := range readings {
		rest := r.rest
		i := 0
		switch r.prog {
		case "su":
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "-c" && i+1 < len(rest) && rest[i+1].Literal {
					break
				}
				if tok != "0" && tok != "root" && !strings.HasPrefix(tok, "-") {
					break
				}
				i++
			}
			if i+1 < len(rest) && rest[i].Literal && rest[i].Value == "-c" {
				out = append(out, wrappedCommand{prog: "sh", rest: []callWord{{Value: "-c", Literal: true}, rest[i+1]}})
				continue
			}
		case "run-as":
			// run-as <package> [--user <id>] <cmd...>
			if i < len(rest) {
				i++ // skip package name
			}
			for i < len(rest) && rest[i].Literal && strings.HasPrefix(rest[i].Value, "-") {
				if rest[i].Value == "--user" {
					i += 2
					continue
				}
				i++
			}
		default:
			out = append(out, r)
			continue
		}
		inner, more := androidRemoteReadings(rest[min(i, len(rest)):])
		out = append(out, inner...)
		incomplete = incomplete || more
	}
	if len(out) > argvMaxWrapperCandidates {
		return out[:argvMaxWrapperCandidates], true
	}
	return out, incomplete
}

// classifyShellCommand analyzes a shell command AST so Android adb/am/content
// invocations are not misclassified as HTTP mutations, while compound commands
// and nested HTTP invocations remain strictly classified. Statements that
// send no HTTP request (adb deeplinks, sqlmap direct database connections,
// local-only HTTPie requests, printed text, and ssh, gdb or make invocations
// judged by the commands they run) are skipped for host collection, so they
// record no baseline; hosts from real HTTP statements in the same compound
// command are preserved. incomplete reports that a runner payload
// nested past the expansion bound stayed unclassified, so the
// result is not a confirmed read even when mutating is false.
// skippedOnlyVars and otherUseVars report how the command reads
// variables, for a caller whose assignment feeds a nested sh -c or
// eval payload.

// stdinConsumptionDepth bounds how deeply shell payloads and converted
// command texts nest while deciding whether a consumer actually reads
// its stdin. Past the bound consumption is not established, so copied
// contents are not charged as a read baseline.
const stdinConsumptionDepth = 8

// stdinConsumption is how firmly a consumer ties its stdin to an
// HTTP request. Confirmed consumption sends the stdin contents as
// request arguments or request text, so they charge as the host a
// read-only request reads and a mutating request mutates. Possible
// consumption only reads stdin as script source, interactive
// commands or code input with no request in sight: the contents may
// name a destination a mutation reaches, so a mutating consumer
// still charges them, but a read-only one credits no baseline for a
// script that may only print the URL it was fed.
type stdinConsumption int

const (
	stdinNone stdinConsumption = iota
	stdinPossible
	stdinConfirmed
)

func maxStdinConsumption(a, b stdinConsumption) stdinConsumption {
	if b > a {
		return b
	}
	return a
}

// stdinCall is one simple command in a statement or shell text,
// with the readings it may run, the variables it expands, and
// whether an argument substitution copies its stdin.
type stdinCall struct {
	stmt       *syntax.Stmt
	readings   []wrappedCommand
	refs       []string
	substStdin bool
}

// collectStdinCalls returns the simple commands under root whose
// stdin is still the one root inherited: a later pipeline stage
// reads the upstream stage's output, and a statement with its own
// stdin redirect reads that instead. The root statement itself is
// exempt when exemptRoot is set, because its stdin is the one being
// judged, redirect contents included.
func collectStdinCalls(root syntax.Node, exemptRoot bool) []stdinCall {
	pipeFed := map[*syntax.Stmt]bool{}
	seenPipe := map[*syntax.BinaryCmd]bool{}
	var pipelineStages func(stmt *syntax.Stmt, stages *[]*syntax.Stmt)
	pipelineStages = func(stmt *syntax.Stmt, stages *[]*syntax.Stmt) {
		if bin, ok := stmt.Cmd.(*syntax.BinaryCmd); ok &&
			(bin.Op == syntax.Pipe || bin.Op == syntax.PipeAll) {
			seenPipe[bin] = true
			pipelineStages(bin.X, stages)
			pipelineStages(bin.Y, stages)
			return
		}
		*stages = append(*stages, stmt)
	}
	syntax.Walk(root, func(n syntax.Node) bool {
		bin, ok := n.(*syntax.BinaryCmd)
		if !ok || (bin.Op != syntax.Pipe && bin.Op != syntax.PipeAll) || seenPipe[bin] {
			return true
		}
		var stages []*syntax.Stmt
		pipelineStages(&syntax.Stmt{Cmd: bin}, &stages)
		for _, stage := range stages[1:] {
			pipeFed[stage] = true
		}
		return true
	})
	type span struct{ lo, hi int }
	var excluded []span
	var stmts []*syntax.Stmt
	syntax.Walk(root, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		stmts = append(stmts, stmt)
		if exemptRoot && stmt == root {
			return true
		}
		if pipeFed[stmt] || statementReplacesStdin(stmt) {
			excluded = append(excluded,
				span{int(stmt.Pos().Offset()), int(stmt.End().Offset())})
		}
		return true
	})
	var calls []stdinCall
	for _, stmt := range stmts {
		lo, hi := int(stmt.Pos().Offset()), int(stmt.End().Offset())
		inside := false
		for _, ex := range excluded {
			if lo >= ex.lo && hi <= ex.hi {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			continue
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, _ := unwrapReadings(words)
		calls = append(calls, stdinCall{
			stmt: stmt, readings: readings,
			refs: collectParamRefs(call.Args...), substStdin: substReadsStdin(call),
		})
	}
	return calls
}

// substReadsStdin reports whether a command or process substitution
// in the call's arguments copies the call's stdin: $(cat), $(head
// -1), $(cat /dev/stdin) and the like. A substitution reading a
// named file copies that file instead.
func substReadsStdin(call *syntax.CallExpr) bool {
	reads := false
	for _, arg := range call.Args {
		syntax.Walk(arg, func(n syntax.Node) bool {
			switch n.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst:
			default:
				return true
			}
			syntax.Walk(n, func(inner syntax.Node) bool {
				stmt, ok := inner.(*syntax.Stmt)
				if !ok {
					return true
				}
				if statementReplacesStdin(stmt) {
					return true
				}
				innerCall, ok := stmt.Cmd.(*syntax.CallExpr)
				if !ok || len(innerCall.Args) == 0 {
					// $(< /dev/stdin) copies stdin
					// with no command at all.
					for _, redir := range stmt.Redirs {
						if name, ok := redirectFileName(redir); ok && isStdinAlias(name) {
							reads = true
						}
					}
					return true
				}
				words := make([]callWord, len(innerCall.Args))
				for i, a := range innerCall.Args {
					words[i] = callWordOf(a)
					words[i].word = a
				}
				readings, _ := unwrapReadings(words)
				for _, r := range readings {
					prog := strings.ToLower(wrapperProgramBase(r.prog))
					if prog != "cat" && prog != "head" && prog != "tail" {
						continue
					}
					operands := copyCommandOperands(prog, r.rest)
					for _, tok := range operands {
						if tok == "-" || isStdinAlias(tok) {
							reads = true
						}
					}
					if len(operands) == 0 {
						reads = true
					}
				}
				return true
			})
			return false
		})
	}
	return reads
}

// isStdinAlias reports whether a file name is a device path that
// opens descriptor 0 itself.
func isStdinAlias(name string) bool {
	switch name {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// readBoundVars returns the variables a read command binds from its
// stdin, REPLY when it names none.
func readBoundVars(r wrappedCommand) []string {
	if strings.ToLower(wrapperProgramBase(r.prog)) != "read" {
		return nil
	}
	var vars []string
	endOpts := false
	for i := 0; i < len(r.rest); i++ {
		w := r.rest[i]
		tok := commandWordText(w)
		switch {
		case endOpts:
			if w.Literal && tok != "" {
				vars = append(vars, tok)
			}
		case tok == "--":
			endOpts = true
		case len(tok) > 1 && tok[0] == '-':
			flags := tok[1:]
			for k := 0; k < len(flags); k++ {
				if strings.IndexByte("adnNptui", flags[k]) >= 0 {
					if k+1 == len(flags) {
						i++
					}
					k = len(flags)
				}
			}
		case w.Literal && tok != "":
			vars = append(vars, tok)
		}
	}
	if len(vars) == 0 {
		vars = append(vars, "REPLY")
	}
	return vars
}

// wordRefsBound reports whether one supplied word expands a
// variable read bound from stdin.
func wordRefsBound(w callWord, bound map[string]bool) bool {
	if w.word != nil {
		for _, ref := range collectParamRefs(w.word) {
			if bound[ref] {
				return true
			}
		}
		return false
	}
	for _, ref := range envParamRefs(w) {
		if bound[ref] {
			return true
		}
	}
	text := commandWordText(w)
	for name := range bound {
		if strings.Contains(text, "$"+name) || strings.Contains(text, "${"+name) {
			return true
		}
	}
	return false
}

// payloadBoundUseReachesRequest substitutes a placeholder URL for
// the bound value where a nested payload reads it, by variable name
// or by positional parameter, and judges the result as written
// shell text. The placeholder host reaching the classified host
// list is the evidence the value feeds a request: sh -c 'curl "$1"'
// counts, sh -c 'echo "$1"' only prints it and counts for nothing,
// however the wrapper received it.
func payloadBoundUseReachesRequest(payload string, names []string, positionals map[int]bool) bool {
	substituted := payload
	for _, name := range names {
		re := regexp.MustCompile(`\$\{` + regexp.QuoteMeta(name) + `(?:[^}]*)\}|\$` + regexp.QuoteMeta(name) + `\b`)
		substituted = re.ReplaceAllString(substituted, "https://stdin.invalid/api")
	}
	for i := range positionals {
		n := strconv.Itoa(i)
		re := regexp.MustCompile(`\$\{` + n + `(?:[^}]*)\}|\$` + n)
		substituted = re.ReplaceAllString(substituted, "https://stdin.invalid/api")
	}
	if len(positionals) > 0 {
		re := regexp.MustCompile(`\$\{[@*](?:[^}]*)\}|\$[@*]`)
		substituted = re.ReplaceAllString(substituted, "https://stdin.invalid/api")
	}
	if substituted == payload || !strings.Contains(substituted, "stdin.invalid") {
		return false
	}
	hosts, _, _, ok, _, _, _ := classifyShellCommand(substituted, 0)
	if !ok {
		return shellTextHasRequest(substituted, 0)
	}
	return slices.Contains(hosts, "stdin.invalid")
}

// suppliedBoundNames returns the environment names a statement
// supplies a bound value under, through prefix assignments and
// wrapper assignments: U=$u sh -c 'curl "$U"' hands the nested
// shell the value as U, not as the variable read bound.
func suppliedBoundNames(c stdinCall, r wrappedCommand, bound map[string]bool) []string {
	var names []string
	if call, ok := c.stmt.Cmd.(*syntax.CallExpr); ok {
		for _, a := range call.Assigns {
			if a.Name == nil {
				continue
			}
			for _, ref := range collectParamRefs(assignValueWords(a)...) {
				if bound[ref] {
					names = append(names, a.Name.Value)
					break
				}
			}
		}
	}
	for _, w := range r.wrappers {
		if !w.AssignLike {
			continue
		}
		m := shellAssignNameRe.FindStringSubmatch(w.Value)
		if m != nil && wordRefsBound(w, bound) {
			names = append(names, m[1])
		}
	}
	return names
}

// boundUseReachesRequest reports whether a bound variable's value
// reaches an actual request in one reading. An HTTP client or raw
// transport expanding it sends it. A shell, interpreter or
// converted payload counts only when the value, traced through the
// positional arguments, environment names or inline expansion that
// carry it in, lands in a request inside that payload: a wrapper
// merely receiving the value, or a payload that only prints it,
// confirms nothing and credits no baseline. exported names the
// bound variables a nested process can see by name.
func boundUseReachesRequest(c stdinCall, r wrappedCommand, bound, exported map[string]bool) bool {
	prog := strings.ToLower(wrapperProgramBase(r.prog))
	if httpClientProgs[prog] || rawHTTPTransportProgs[prog] {
		for _, ref := range c.refs {
			if bound[ref] {
				return true
			}
		}
		return false
	}
	supplied := suppliedBoundNames(c, r, bound)
	var visible []string
	for name := range exported {
		if bound[name] {
			visible = append(visible, name)
		}
	}
	visible = append(visible, supplied...)
	if r.commandText {
		// The local shell expands the bound value into the
		// converted command text before it runs, so a
		// reference there is a reference to the value.
		var names []string
		for name := range bound {
			names = append(names, name)
		}
		return payloadBoundUseReachesRequest(r.text, append(names, supplied...), nil)
	}
	if isShellWrapper(prog) {
		if payload, payloadIdx, ok := extractShellDashCParts(prog, r.rest); ok {
			positionals := map[int]bool{}
			suppliedWords := r.rest[payloadIdx+1:]
			for i, w := range suppliedWords {
				// The first word after the payload is
				// $0; the rest are $1, $2, and so on.
				if i >= 1 && wordRefsBound(w, bound) {
					positionals[i] = true
				}
			}
			return payloadBoundUseReachesRequest(payload, visible, positionals)
		}
		// A payload the local shell expands inline, sh -c
		// "curl $u", carries the value in its rendered
		// text. A script file operand runs code the guard
		// cannot read, so an argument handed to it
		// confirms nothing.
		var parts []string
		for _, w := range r.rest {
			parts = append(parts, commandWordText(w))
		}
		var names []string
		for name := range bound {
			names = append(names, name)
		}
		return payloadBoundUseReachesRequest(strings.Join(parts, " "), names, nil)
	}
	if isScriptInterpreter(prog) {
		inv := parseInterpreterInvocation(prog, r.rest)
		if inv.hasCode {
			if !codeMakesHTTPRequest(inv.code) {
				return false
			}
			if codeReadsArgv(inv.code) {
				for _, w := range r.rest {
					if wordRefsBound(w, bound) {
						return true
					}
				}
			}
			for _, name := range visible {
				if strings.Contains(inv.code, `"`+name+`"`) ||
					strings.Contains(inv.code, `'`+name+`'`) ||
					strings.Contains(inv.code, "{"+name+"}") ||
					strings.Contains(inv.code, "$"+name) {
					return true
				}
			}
			return false
		}
		// Inline code the local shell expands, python3 -c
		// "urlopen('$u')", carries the value in its
		// rendered text; a script file operand does not
		// confirm a use the guard cannot read.
		var parts []string
		for _, w := range r.rest {
			parts = append(parts, commandWordText(w))
		}
		rendered := strings.Join(parts, " ")
		for name := range bound {
			re := regexp.MustCompile(`\$\{` + regexp.QuoteMeta(name) + `(?:[^}]*)\}|\$` + regexp.QuoteMeta(name) + `\b`)
			rendered = re.ReplaceAllString(rendered, "https://stdin.invalid/api")
		}
		return strings.Contains(rendered, "stdin.invalid") && codeMakesHTTPRequest(rendered)
	}
	return false
}

// stdinDataflowConfirmed reports whether stdin reaches a request
// through shell data flow inside one statement or shell text: a
// read binds a variable a request-bearing command then expands
// (read u; curl -X POST "$u", while read u; do curl "$u"; done),
// or a request argument substitutes a copy of stdin (curl -X POST
// "$(cat)"). A variable only echoed back sends no request, and a
// nested payload that only prints the value it was handed sends
// none either.
func stdinDataflowConfirmed(calls []stdinCall) bool {
	bound := map[string]bool{}
	exported := map[string]bool{}
	for _, c := range calls {
		if statementReplacesStdin(c.stmt) {
			continue
		}
		for _, r := range c.readings {
			for _, v := range readBoundVars(r) {
				bound[v] = true
			}
			switch strings.ToLower(wrapperProgramBase(r.prog)) {
			case "export", "declare", "typeset":
				for _, w := range r.rest {
					tok := commandWordText(w)
					if name, _, ok := strings.Cut(tok, "="); ok {
						exported[name] = true
					} else if tok != "" && !strings.HasPrefix(tok, "-") {
						exported[tok] = true
					}
				}
			}
		}
	}
	for _, c := range calls {
		for _, r := range c.readings {
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			if nonRequestReading(r) {
				continue
			}
			if c.substStdin && (httpClientProgs[prog] || rawHTTPTransportProgs[prog]) {
				return true
			}
			if !httpClientProgs[prog] && !rawHTTPTransportProgs[prog] &&
				!isShellWrapper(prog) && !isScriptInterpreter(prog) && !r.commandText {
				continue
			}
			if boundUseReachesRequest(c, r, bound, exported) {
				return true
			}
		}
	}
	return false
}

// compoundChildMutating reports whether any request inside a
// compound statement mutates: the while loop body curl -X POST, a
// brace stage xargs curl -X POST, a nested shell payload. The
// compound statement itself renders shallowly without its body, so
// its mutation verdict has to come from its children, judged the
// way the main walk judges them. Printed request text inside the
// compound sends nothing and does not count.
func compoundChildMutating(stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	mutating := false
	syntax.Walk(stmt, func(n syntax.Node) bool {
		if mutating {
			return false
		}
		child, ok := n.(*syntax.Stmt)
		if !ok || child == stmt {
			return true
		}
		call, ok := child.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, incomplete := unwrapReadings(words)
		if incomplete {
			mutating = true
			return false
		}
		for _, r := range readings {
			if nonRequestReading(r) {
				continue
			}
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			switch {
			case r.text != "":
				if _, mut, _, parsed, subIncomplete, _, _, _ := classifyShellCommandWithBudget(r.text, depth+1, budget); parsed {
					mutating = mut || subIncomplete
				} else {
					mutating = textMatchesMutatingHTTP(r.text)
				}
			case prog == "echo" || prog == "printf":
				// Printed text sends no request.
			case isShellWrapper(prog):
				if payload, _, ok := extractShellDashCParts(prog, r.rest); ok {
					if _, mut, _, parsed, subIncomplete, _, _, _ := classifyShellCommandWithBudget(payload, depth+1, budget); parsed {
						mutating = mut || subIncomplete
					} else {
						mutating = textMatchesMutatingHTTP(payload)
					}
				}
			case isScriptInterpreter(prog):
				if inv := parseInterpreterInvocation(prog, r.rest); inv.hasCode {
					mutating = scriptPayloadMatchesMutatingHTTP(prog, inv.code, depth, budget)
				}
			default:
				mutating = commandMatchesMutatingHTTP(r.prog, r.rest, renderStmtShallow(child), child, depth, budget)
			}
			if mutating {
				return false
			}
		}
		return true
	})
	return mutating
}

// statementStdinConsumption reports how firmly a statement ties its
// stdin to an HTTP request: an xargs or parallel child that sends a
// request with the lines it is fed, a raw transport, an HTTP client
// option that reads stdin, and shell data flow into a request are
// confirmed; a shell or interpreter reading its script, or code
// that reads stdin with no request in sight, is only possible. A
// shell running a payload that ignores stdin (sh -c 'true'), an
// interpreter running inline code that never touches stdin
// (python3 -c 'pass'), and a client whose destination is in its own
// arguments (curl https://other) do not consume it, so copied
// contents fed to them credit no baseline. Non-request invocations
// (an offline HTTPie preview, a sqlmap direct database connection,
// an adb deeplink) never consume it as a request either.
func statementStdinConsumption(stmt *syntax.Stmt) stdinConsumption {
	if stmt == nil {
		return stdinNone
	}
	calls := collectStdinCalls(stmt, true)
	level := stdinNone
	for _, c := range calls {
		for _, r := range c.readings {
			level = maxStdinConsumption(level, readingStdinConsumption(r, 0))
		}
	}
	if level < stdinConfirmed && stdinDataflowConfirmed(calls) {
		level = stdinConfirmed
	}
	return level
}

// statementReplacesStdin reports whether a statement's own redirects
// leave descriptor 0 pointing somewhere other than the stdin it
// inherited, so pipeline contents fed to it are not what it reads.
// Redirects apply in shell order and descriptor identity travels
// through copies and moves: 3<&0 </dev/null <&3 restores the pipe
// through descriptor 3, while </dev/null 3<&0 <&3 copies the
// replacement. Opening a stdin device path duplicates whatever
// descriptor 0 points at when the redirect runs.
func statementReplacesStdin(stmt *syntax.Stmt) bool {
	if stmt == nil {
		return false
	}
	// inherited tracks, per descriptor, whether it still points at
	// the stdin the statement inherited. Descriptor 0 starts
	// there; every other descriptor starts unknown, which counts
	// as somewhere else.
	inherited := map[string]bool{"0": true}
	fdOf := func(redir *syntax.Redirect, def string) string {
		if redir.N != nil && redir.N.Value != "" {
			return redir.N.Value
		}
		return def
	}
	dup := func(fd string, redir *syntax.Redirect) {
		target, ok := redirectFileName(redir)
		switch {
		case !ok || target == "-":
			inherited[fd] = false
		case isAllDigits(target):
			inherited[fd] = inherited[target]
		case len(target) > 1 && target[len(target)-1] == '-' &&
			isAllDigits(target[:len(target)-1]):
			src := target[:len(target)-1]
			inherited[fd] = inherited[src]
			inherited[src] = false
		default:
			inherited[fd] = false
		}
	}
	for _, redir := range stmt.Redirs {
		switch redir.Op {
		case syntax.RdrIn, syntax.RdrInOut:
			fd := fdOf(redir, "0")
			if name, ok := redirectFileName(redir); ok && isStdinAlias(name) {
				inherited[fd] = inherited["0"]
			} else {
				inherited[fd] = false
			}
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			inherited[fdOf(redir, "0")] = false
		case syntax.DplIn:
			dup(fdOf(redir, "0"), redir)
		case syntax.RdrOut, syntax.AppOut, syntax.ClbOut:
			inherited[fdOf(redir, "1")] = false
		case syntax.DplOut:
			if target, ok := redirectFileName(redir); redir.N == nil && ok &&
				!isAllDigits(target) && target != "-" &&
				!(len(target) > 1 && target[len(target)-1] == '-' &&
					isAllDigits(target[:len(target)-1])) {
				// >&file sends both descriptors to
				// the file. A numeric target, a move
				// or a closure is duplication of
				// descriptor 1 instead: >&0 means
				// 1>&0, so the inherited stdin it
				// saves stays restorable by a later
				// <&1.
				inherited["1"] = false
				inherited["2"] = false
			} else {
				dup(fdOf(redir, "1"), redir)
			}
		case syntax.RdrAll, syntax.AppAll:
			inherited["1"] = false
			inherited["2"] = false
		}
	}
	return !inherited["0"]
}

// shellTextStdinConsumption reports how firmly shell command text
// ties the stdin it inherits to an HTTP request. Only a statement
// whose stdin is still the inherited one counts: a later pipeline
// stage reads the upstream stage's output, and a statement with its
// own stdin redirect reads that instead. A cat copy feeding a later
// stage is charged where the copy is recorded, not here.
func shellTextStdinConsumption(text string, depth int) stdinConsumption {
	if depth > stdinConsumptionDepth || strings.TrimSpace(text) == "" {
		return stdinNone
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return stdinNone
	}
	calls := collectStdinCalls(f, false)
	level := stdinNone
	for _, c := range calls {
		for _, r := range c.readings {
			level = maxStdinConsumption(level, readingStdinConsumption(r, depth))
		}
	}
	if level < stdinConfirmed && stdinDataflowConfirmed(calls) {
		level = stdinConfirmed
	}
	return level
}

// nonRequestReading reports whether a reading sends no HTTP request
// even though its program can: an offline HTTPie preview, a sqlmap
// direct database connection, or an adb invocation that is not a
// shell command. Its stdin lines credit no baseline.
func nonRequestReading(r wrappedCommand) bool {
	prog := strings.ToLower(wrapperProgramBase(r.prog))
	switch {
	case httpieClientProgs[prog]:
		mut, localOnly := httpieArgsMutating(prog, r.rest)
		return localOnly && !mut
	case prog == "sqlmap" || prog == "sqlmap.py":
		return sqlmapDirectMode(r.rest)
	case prog == "adb":
		isShell, _ := adbShellRemoteWords(r.rest)
		return !isShell
	}
	return false
}

// xargsState is how one xargs invocation feeds its child: whether
// xargs is present at all, whether it read its input lines from a
// file instead of stdin, whether it exits on --help or --version
// before running the child, and the replacement string it inserts
// into the child's arguments, when it has one.
type xargsState struct {
	present    bool
	argFile    bool
	exits      bool
	replace    string
	hasReplace bool
}

// xargsWrapperState reads the wrappers unwrapReadings stripped for
// an xargs invocation, parsing its options by arity: a value-taking
// option's operand is never scanned for further option letters, so
// the arg in -Iarg is the replacement string, not an -a arg file.
func xargsWrapperState(wrappers []callWord) xargsState {
	var st xargsState
	for i, w := range wrappers {
		if !w.Literal || w.AssignLike ||
			strings.ToLower(wrapperProgramBase(w.Value)) != "xargs" {
			continue
		}
		st.present = true
		opts := wrappers[i+1:]
		for j := 0; j < len(opts); j++ {
			if !opts[j].Literal {
				continue
			}
			tok := opts[j].Value
			if tok == "--" {
				break
			}
			if name, val, hasEq := strings.Cut(strings.TrimPrefix(tok, "--"), "="); strings.HasPrefix(tok, "--") {
				switch name {
				case "help", "version":
					st.exits = true
				case "arg-file":
					st.argFile = true
					if !hasEq {
						j++
					}
				case "replace":
					st.hasReplace = true
					st.replace = "{}"
					if hasEq {
						st.replace = val
					}
				case "delimiter", "eof", "max-lines", "max-args",
					"max-procs", "max-chars", "process-slot-var":
					if !hasEq {
						j++
					}
				}
				continue
			}
			if len(tok) < 2 || tok[0] != '-' {
				continue
			}
			flags := tok[1:]
			for k := 0; k < len(flags); k++ {
				ch := flags[k]
				switch {
				case ch == 'i':
					// -i is -I{} with an optional
					// attached replacement string.
					st.hasReplace = true
					st.replace = "{}"
					if k+1 < len(flags) {
						st.replace = flags[k+1:]
					}
					k = len(flags)
				case ch == 'e':
					// Deprecated -e takes an optional
					// attached end-of-file string.
					k = len(flags)
				case strings.IndexByte("adEILlnPs", ch) >= 0:
					val := ""
					if k+1 < len(flags) {
						val = flags[k+1:]
					} else if j+1 < len(opts) {
						j++
						val = opts[j].Value
					}
					if ch == 'a' {
						st.argFile = true
					}
					if ch == 'I' {
						st.hasReplace = true
						st.replace = val
					}
					k = len(flags)
				case strings.IndexByte("0prtx", ch) >= 0:
				default:
					// An option xargs does not have
					// ends the bundle: its operand,
					// if any, is not option letters.
					k = len(flags)
				}
			}
		}
	}
	return st
}

// codeReadsStdin reports whether inline interpreter code references
// its stdin, or starts a child process that inherits it.
func codeReadsStdin(code string) bool {
	code = strings.ToLower(code)
	for _, marker := range []string{
		"stdin", "input(", "raw_input(", "readline", "readlines",
		"gets", "io.read", "$input", "console.in", "subprocess",
		"os.system", "popen", "system(", "exec(", "spawn",
		"child_process", "open(0", "os.read(0", "os.fdopen(0",
		"read(0", "readfilesync(0", "/dev/stdin", "/dev/fd/0",
		"/proc/self/fd/0", "fdopen(0", "io.new(0", "file.new(0",
	} {
		if strings.Contains(code, marker) {
			return true
		}
	}
	return false
}

// codeMakesHTTPRequest reports whether inline interpreter code
// shows a request being made, as opposed to only reading or
// printing its input. Code that reads stdin and makes a request
// ties the stdin contents to that request; code that only prints
// what it read credits no baseline.
func codeMakesHTTPRequest(code string) bool {
	code = strings.ToLower(code)
	for _, marker := range []string{
		"urlopen", "requests.", "httpx", "urllib", "http.client",
		"fetch(", "axios", "http.get", "http.post", "http.request",
		"https.get", "https.request", "net::http", "open-uri",
		"lwp", "curl", "wget", "net/http", "httpclient",
		"restclient", "faraday", "typhoeus", "guzzle",
		"file_get_contents", "socket", "aiohttp", "session.get",
		"session.post", "client.get", "client.post",
	} {
		if strings.Contains(code, marker) {
			return true
		}
	}
	return false
}

// codeReadsArgv reports whether inline interpreter code references
// the arguments an xargs or parallel parent appends to it.
func codeReadsArgv(code string) bool {
	code = strings.ToLower(code)
	return strings.Contains(code, "argv") ||
		strings.Contains(code, "$args") ||
		strings.Contains(code, "deno.args")
}

// shellPayloadReadsPositional reports whether a shell payload reads
// the positional arguments an xargs or parallel parent supplies.
func shellPayloadReadsPositional(payload string) bool {
	for _, marker := range []string{
		"$@", "$*", "${@", "${*",
		"$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9",
		"${1", "${2", "${3", "${4", "${5", "${6", "${7", "${8", "${9",
	} {
		if strings.Contains(payload, marker) {
			return true
		}
	}
	return false
}

// shellInvocation is how one shell invocation gets its commands: a
// -c payload, a script read from stdin (no operand, -s, or a -
// operand), a script file operand, or an invocation that exits on an
// option it does not accept before running anything. Interactive
// shells also read commands from stdin after any payload or script.
type shellInvocation struct {
	payload     string
	hasPayload  bool
	stdinScript bool
	scriptFile  bool
	interactive bool
	exits       bool
}

func parseShellInvocation(prog string, rest []callWord) shellInvocation {
	var inv shellInvocation
	if payload, _, ok := extractShellDashCParts(prog, rest); ok {
		inv.payload, inv.hasPayload = payload, true
		// An interactive flag alongside -c still reads stdin
		// commands after the payload.
		for _, w := range rest {
			if w.Literal && len(w.Value) > 1 && w.Value[0] == '-' &&
				w.Value[1] != '-' && strings.ContainsRune(w.Value[1:], 'i') {
				inv.interactive = true
			}
		}
		return inv
	}
	hasS := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.Literal {
			// An operand or option only known when the
			// command runs establishes no consumption.
			inv.exits = true
			return inv
		}
		tok := w.Value
		switch {
		case tok == "--":
			if i+1 < len(rest) {
				inv.stdinScript = hasS ||
					(rest[i+1].Literal && rest[i+1].Value == "-")
				inv.scriptFile = !inv.stdinScript
			} else {
				inv.stdinScript = true
			}
			return inv
		case tok == "-":
			inv.stdinScript = true
			return inv
		case hasS:
			// sh -s name args reads its script from stdin;
			// the operands are positional arguments.
			inv.stdinScript = true
			return inv
		case !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+"):
			inv.scriptFile = true
			return inv
		case strings.HasPrefix(tok, "--"):
			name, _, hasEq := strings.Cut(tok[2:], "=")
			switch {
			case name == "help" || name == "version":
				inv.exits = true
				return inv
			case shellLongArg[name]:
				if !hasEq {
					i++
				}
			case shellLongNoArg[name]:
				if name == "interactive" {
					inv.interactive = true
				}
			default:
				inv.exits = true
				return inv
			}
		default:
			sign, flags := tok[0], tok[1:]
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case ch == 'c' && sign == '-':
					// A -c whose payload is not a
					// literal establishes no
					// consumption.
					inv.exits = true
					return inv
				case ch == 's' && sign == '-':
					hasS = true
				case ch == 'i' && sign == '-':
					inv.interactive = true
				case ch == 'o' || ch == 'O':
					if j+1 == len(flags) {
						i++
					}
					j = len(flags)
				case strings.IndexByte(shellShortNoArg, ch) >= 0:
				default:
					inv.exits = true
					return inv
				}
			}
		}
	}
	inv.stdinScript = true
	return inv
}

// interpreterInvocation is how one script interpreter invocation
// gets its code, in the same terms as shellInvocation. Loop modes
// (perl -n, ruby -p, php -R) run their code over stdin lines, and
// interactive modes read commands from stdin after any code.
type interpreterInvocation struct {
	code        string
	hasCode     bool
	stdinScript bool
	scriptFile  bool
	loopStdin   bool
	interactive bool
	exits       bool
}

func parseInterpreterInvocation(prog string, rest []callWord) interpreterInvocation {
	var inv interpreterInvocation
	// A word only known when the command runs is marked, not
	// fatal: options and the code operand are parsed first, so a
	// trailing expanding argument after known code (python3 -c
	// '...' "$HOME") does not discard the code's stdin reading.
	// A marked word where an option, the code or the script
	// operand is still being decided establishes no consumption.
	const nonLiteral = "\x00nonliteral"
	toks := make([]string, len(rest))
	for i, w := range rest {
		if !w.Literal {
			toks[i] = nonLiteral
			continue
		}
		toks[i] = w.Value
	}
	switch prog {
	case "go":
		// go run file.go receives arguments; no go form reads
		// its program from stdin.
		if len(toks) > 1 && toks[0] == "run" {
			inv.scriptFile = true
		} else {
			inv.exits = true
		}
		return inv
	case "deno":
		if len(toks) == 0 || toks[0] == "repl" {
			inv.stdinScript = true
			return inv
		}
		switch toks[0] {
		case "eval":
			if len(toks) > 1 && toks[1] != nonLiteral {
				inv.code, inv.hasCode = toks[1], true
			} else {
				inv.exits = true
			}
		case "run":
			for _, tok := range toks[1:] {
				if tok == "-" {
					inv.stdinScript = true
					return inv
				}
				if !strings.HasPrefix(tok, "-") {
					inv.scriptFile = true
					return inv
				}
			}
			inv.exits = true
		default:
			inv.exits = true
		}
		return inv
	case "pwsh", "powershell":
		for i := 0; i < len(toks); i++ {
			tok, lower := toks[i], strings.ToLower(toks[i])
			switch {
			case lower == "-command" || lower == "-c":
				if i+1 < len(toks) && toks[i+1] != nonLiteral {
					inv.code, inv.hasCode = toks[i+1], true
				} else {
					inv.exits = true
				}
				return inv
			case lower == "-file" || lower == "-f":
				inv.scriptFile = true
				return inv
			case lower == "-encodedcommand" || lower == "-e" ||
				lower == "-ec" || lower == "-help" || lower == "-h" ||
				lower == "--help" || lower == "-version":
				inv.exits = true
				return inv
			case lower == "-noexit":
				inv.interactive = true
			case lower == "-nologo" || lower == "-noprofile" ||
				lower == "-noninteractive" || lower == "-mta" ||
				lower == "-sta":
			case lower == "-executionpolicy" || lower == "-windowstyle" ||
				lower == "-workingdirectory" || lower == "-inputformat" ||
				lower == "-outputformat" || lower == "-configurationname":
				i++
			case tok == "-":
				inv.stdinScript = true
				return inv
			case strings.HasPrefix(tok, "-"):
				inv.exits = true
				return inv
			default:
				inv.scriptFile = true
				return inv
			}
		}
		inv.stdinScript = true
		return inv
	}
	// python, node, perl, ruby, php and bun share one scan with
	// per-program code, loop, check and value option letters.
	var codeChars, loopChars, valueChars, noArgChars string
	switch {
	case strings.HasPrefix(prog, "python"):
		codeChars, valueChars, noArgChars = "c", "WX", "bBEdhiIOqsuvV"
	case prog == "node" || prog == "nodejs":
		codeChars, valueChars, noArgChars = "ep", "r", "hiv"
	case prog == "bun":
		codeChars, noArgChars = "e", "hv"
	case strings.HasPrefix(prog, "perl"):
		codeChars, loopChars, valueChars, noArgChars = "eE", "np", "FIMm", "adhlstuvwWUx"
	case strings.HasPrefix(prog, "ruby"):
		codeChars, loopChars, valueChars, noArgChars = "e", "np", "IrKEFC", "adhlsvWwUy"
	case strings.HasPrefix(prog, "php"):
		codeChars, valueChars, noArgChars = "r", "cdz", "aehimnqsvw"
	}
	helpVersion := false
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		switch {
		case tok == nonLiteral:
			inv.exits = true
			return inv
		case tok == "--":
			if i+1 < len(toks) {
				inv.stdinScript = toks[i+1] == "-"
				inv.scriptFile = !inv.stdinScript
			} else {
				inv.stdinScript = prog != "bun"
				inv.exits = prog == "bun"
			}
			return inv
		case tok == "-":
			inv.stdinScript = true
			return inv
		case prog == "bun" && tok == "run" && i == 0:
			// bun run - reads its program from stdin; bun
			// run file receives arguments.
			for _, next := range toks[1:] {
				if next == "-" {
					inv.stdinScript = true
					return inv
				}
				if !strings.HasPrefix(next, "-") {
					inv.scriptFile = true
					return inv
				}
			}
			inv.exits = true
			return inv
		case !strings.HasPrefix(tok, "-"):
			inv.scriptFile = true
			return inv
		case strings.HasPrefix(tok, "--"):
			name, val, hasEq := strings.Cut(tok[2:], "=")
			switch name {
			case "help", "version":
				inv.exits = true
				return inv
			case "eval", "print":
				if hasEq {
					inv.code, inv.hasCode = val, true
				} else if i+1 < len(toks) && toks[i+1] != nonLiteral {
					i++
					inv.code, inv.hasCode = toks[i], true
				} else {
					inv.exits = true
				}
				return inv
			case "check":
				inv.exits = true
				return inv
			case "interactive":
				inv.interactive = true
			case "require", "import", "loader", "experimental-loader",
				"input-type", "conditions", "title":
				if !hasEq {
					i++
				}
			default:
				if !hasEq || (prog != "node" && prog != "nodejs" && prog != "bun") {
					inv.exits = true
					return inv
				}
			}
		default:
			flags := tok[1:]
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case strings.IndexByte(codeChars, ch) >= 0:
					if j+1 < len(flags) {
						inv.code = flags[j+1:]
					} else if i+1 < len(toks) && toks[i+1] != nonLiteral {
						i++
						inv.code = toks[i]
					} else {
						inv.exits = true
						return inv
					}
					inv.hasCode = true
					return inv
				case strings.IndexByte(loopChars, ch) >= 0:
					inv.loopStdin = true
				case prog == "php" && (ch == 'R' || ch == 'F'):
					// php -R and -F run their code
					// over each stdin line.
					inv.loopStdin = true
					inv.hasCode = true
					return inv
				case strings.IndexByte(valueChars, ch) >= 0:
					if j+1 == len(flags) {
						i++
					}
					j = len(flags)
				case ch == 'm' && strings.HasPrefix(prog, "python"):
					// A module receives arguments; it
					// does not read its code from
					// stdin.
					inv.scriptFile = true
					return inv
				case ch == 'c' && (strings.HasPrefix(prog, "perl") ||
					strings.HasPrefix(prog, "ruby") ||
					prog == "node" || prog == "nodejs"):
					// A syntax check executes nothing.
					inv.exits = true
					return inv
				case ch == 'f' && strings.HasPrefix(prog, "php"):
					inv.scriptFile = true
					return inv
				case ch == 'i' && (strings.HasPrefix(prog, "python") ||
					prog == "node" || prog == "nodejs"):
					inv.interactive = true
				case ch == 'a' && strings.HasPrefix(prog, "php"):
					inv.interactive = true
				case strings.IndexByte(noArgChars, ch) >= 0:
					if ch == 'h' || ch == 'V' || ch == 'v' {
						helpVersion = true
					}
				default:
					inv.exits = true
					return inv
				}
			}
		}
	}
	if helpVersion || prog == "bun" {
		// A bare --help or --version form, and bun with no
		// program, exit without reading stdin.
		inv.exits = true
		return inv
	}
	inv.stdinScript = true
	return inv
}

// rawTransportConsumesStdin reports whether a raw transport sends
// its stdin over the connection. A scan or help form sends nothing,
// socat sends stdin only when an address names it, and openssl only
// in its s_client form.
func rawTransportConsumesStdin(prog string, rest []callWord) bool {
	switch prog {
	case "socat":
		for _, w := range rest {
			tok := commandWordText(w)
			if tok == "-" || strings.HasPrefix(strings.ToUpper(tok), "STDIN") ||
				strings.HasPrefix(strings.ToUpper(tok), "STDIO") {
				return true
			}
		}
		return false
	case "openssl":
		for _, w := range rest {
			tok := commandWordText(w)
			if strings.HasPrefix(tok, "-") {
				continue
			}
			return tok == "s_client"
		}
		return false
	default:
		for _, w := range rest {
			if !w.Literal {
				continue
			}
			tok := w.Value
			if tok == "--" || !strings.HasPrefix(tok, "-") || tok == "-" {
				break
			}
			if tok == "--help" || tok == "--version" {
				return false
			}
			if !strings.HasPrefix(tok, "--") &&
				(strings.ContainsRune(tok[1:], 'z') ||
					strings.ContainsRune(tok[1:], 'h')) {
				return false
			}
		}
		return true
	}
}

// replaceFeedsRequest reports whether an xargs replacement string
// inserted into a shell payload or interpreter code lands in a
// request: xargs -I{} sh -c 'curl -X POST {}' and the Python
// urlopen("{}") form count, while sh -c 'echo {}' sends nothing.
// The placeholder host stands in for the inserted line, so the
// payload is judged by the same classification as written text.
func replaceFeedsRequest(text, replace string, code bool) bool {
	if replace == "" || !strings.Contains(text, replace) {
		return false
	}
	substituted := strings.ReplaceAll(text, replace, "https://stdin.invalid/api")
	if code {
		return codeMakesHTTPRequest(substituted)
	}
	hosts, mutating, _, ok, _, _, _ := classifyShellCommand(substituted, 0)
	if !ok {
		return textMatchesMutatingHTTP(substituted)
	}
	if mutating {
		return true
	}
	for _, h := range hosts {
		if h == "stdin.invalid" {
			return true
		}
	}
	return false
}

// appendedArgFeedsRequest reports whether an argument appended to
// converted command text reaches a request: xargs ssh jump curl -X
// POST appends the line to the remote curl, and xargs gdb --args
// curl -X POST to the inferior curl, while xargs ssh jump true
// appends it to a command that sends nothing. The appended words
// join the last simple command in the text.
func appendedArgFeedsRequest(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasSuffix(trimmed, ";") ||
		strings.HasSuffix(trimmed, "&") || strings.HasSuffix(trimmed, "|") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return false
	}
	var last *syntax.Stmt
	syntax.Walk(f, func(n syntax.Node) bool {
		if stmt, ok := n.(*syntax.Stmt); ok {
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				last = stmt
			}
		}
		return true
	})
	if last == nil {
		return false
	}
	call := last.Cmd.(*syntax.CallExpr)
	words := make([]callWord, len(call.Args))
	for i, a := range call.Args {
		words[i] = callWordOf(a)
		words[i].word = a
	}
	readings, _ := unwrapReadings(words)
	for _, r := range readings {
		if nonRequestReading(r) {
			continue
		}
		prog := strings.ToLower(wrapperProgramBase(r.prog))
		switch {
		case httpClientProgs[prog] || rawHTTPTransportProgs[prog]:
			return true
		case isShellWrapper(prog):
			if inv := parseShellInvocation(prog, r.rest); inv.hasPayload &&
				shellPayloadReadsPositional(inv.payload) {
				return true
			}
		case isScriptInterpreter(prog):
			if inv := parseInterpreterInvocation(prog, r.rest); inv.hasCode &&
				codeReadsArgv(inv.code) {
				return true
			}
		}
	}
	return false
}

// argumentReadingConsumes reports whether input lines an xargs or
// parallel parent appends as arguments, or inserts through its
// replacement string, reach a request. The child's own stdin is
// /dev/null under both parents, so a payload or code form counts
// only when it reads its positional arguments, argv or the
// replacement string in a request, while a script file operand
// receives the lines as its arguments. A converted command text
// counts when the appended line joins a request command in it.
func argumentReadingConsumes(r wrappedCommand, depth int, replace string, hasReplace bool) bool {
	if depth > stdinConsumptionDepth || nonRequestReading(r) {
		return false
	}
	if !hasReplace {
		replace = ""
	}
	prog := strings.ToLower(wrapperProgramBase(r.prog))
	if r.commandText {
		return r.text != "" && (shellPayloadReadsPositional(r.text) ||
			replaceFeedsRequest(r.text, replace, false) ||
			appendedArgFeedsRequest(r.text))
	}
	switch {
	case httpClientProgs[prog]:
		return true
	case rawHTTPTransportProgs[prog]:
		return prog != "openssl" || rawTransportConsumesStdin(prog, r.rest)
	case isShellWrapper(prog):
		inv := parseShellInvocation(prog, r.rest)
		if inv.exits {
			return false
		}
		if inv.hasPayload {
			return shellPayloadReadsPositional(inv.payload) ||
				replaceFeedsRequest(inv.payload, replace, false)
		}
		return inv.scriptFile
	case isScriptInterpreter(prog):
		inv := parseInterpreterInvocation(prog, r.rest)
		if inv.exits {
			return false
		}
		if inv.hasCode {
			return codeReadsArgv(inv.code) ||
				replaceFeedsRequest(inv.code, replace, true)
		}
		return inv.scriptFile
	case prog == "adb":
		isShell, remote := adbShellRemoteWords(r.rest)
		if !isShell {
			return false
		}
		if len(remote) == 0 {
			return true
		}
		readings, _ := unwrapReadings(remote)
		for _, child := range readings {
			if argumentReadingConsumes(child, depth+1, replace, hasReplace) {
				return true
			}
		}
		return false
	case prog == "find":
		for _, child := range findExecChildren(r.rest) {
			readings, _ := unwrapReadings(child.words)
			for _, childReading := range readings {
				childProg := strings.ToLower(wrapperProgramBase(childReading.prog))
				if httpClientProgs[childProg] ||
					rawHTTPTransportProgs[childProg] ||
					isShellWrapper(childProg) ||
					isScriptInterpreter(childProg) {
					return true
				}
			}
		}
		return false
	case prog == "su" || prog == "runuser" || prog == "script":
		for i, w := range r.rest {
			if w.Literal && (w.Value == "-c" || w.Value == "--command") &&
				i+1 < len(r.rest) && r.rest[i+1].Literal {
				return shellPayloadReadsPositional(r.rest[i+1].Value) ||
					replaceFeedsRequest(r.rest[i+1].Value, replace, false)
			}
		}
		return false
	}
	return false
}

// parallelStdinConsumption reports how firmly GNU parallel ties its
// stdin to a request: input lines become arguments to its child, or
// commands of their own when it has no child, unless an input
// source (:::, ::::, or an arg file) supplies them instead. In
// --pipe mode the child reads stdin blocks directly. Its default
// replacement string is {}.
func parallelStdinConsumption(rest []callWord, depth int) stdinConsumption {
	inputSource, pipeMode := false, false
	for _, w := range rest {
		tok := commandWordText(w)
		switch {
		case tok == ":::" || tok == "::::" || tok == "-a" ||
			tok == "--arg-file" || strings.HasPrefix(tok, "--arg-file="):
			inputSource = true
		case tok == "--pipe" || tok == "--pipepart":
			pipeMode = true
		}
	}
	if inputSource && !pipeMode {
		return stdinNone
	}
	children := parallelChildren(rest)
	if len(children) == 0 {
		// Input lines run as commands of their own: script
		// source, possible consumption only.
		return stdinPossible
	}
	level := stdinNone
	for _, child := range children {
		readings, _ := unwrapReadings(child.words)
		for _, childReading := range readings {
			if pipeMode {
				level = maxStdinConsumption(level,
					readingStdinConsumption(childReading, depth+1))
			} else if argumentReadingConsumes(childReading, depth+1, "{}", true) {
				return stdinConfirmed
			}
		}
	}
	return level
}

// readingStdinConsumption reports how firmly one unwrapped reading
// ties its stdin to an HTTP request.
func readingStdinConsumption(r wrappedCommand, depth int) stdinConsumption {
	if depth > stdinConsumptionDepth || nonRequestReading(r) {
		return stdinNone
	}
	prog := strings.ToLower(wrapperProgramBase(r.prog))
	if xs := xargsWrapperState(r.wrappers); xs.present {
		if xs.exits {
			return stdinNone
		}
		if !xs.argFile && argumentReadingConsumes(r, depth, xs.replace, xs.hasReplace) {
			// Input lines reach a request as arguments, as
			// replacement text, or appended to converted
			// command text (xargs ssh jump curl -X POST),
			// even though the converted text itself never
			// reads stdin.
			return stdinConfirmed
		}
		// With an arg file the lines come from the file; the
		// child may still read stdin itself below.
	}
	if r.commandText {
		// A converted ssh, gdb or make command reads the
		// stdin its invocation carries only where the
		// command text itself consumes it. An invocation
		// with no explicit command names no consumer.
		if r.text == "" {
			return stdinNone
		}
		return shellTextStdinConsumption(r.text, depth+1)
	}
	switch {
	case httpClientProgs[prog]:
		if _, stdin := consumedRequestInputs(prog, r.rest); stdin {
			return stdinConfirmed
		}
		if prog == "hurl" {
			for _, w := range r.rest {
				if commandWordText(w) == "-" {
					return stdinConfirmed
				}
			}
		}
		return stdinNone
	case rawHTTPTransportProgs[prog]:
		if rawTransportConsumesStdin(prog, r.rest) {
			return stdinConfirmed
		}
		return stdinNone
	case isShellWrapper(prog):
		inv := parseShellInvocation(prog, r.rest)
		if inv.exits {
			return stdinNone
		}
		if inv.hasPayload {
			level := shellTextStdinConsumption(inv.payload, depth+1)
			if inv.interactive {
				level = maxStdinConsumption(level, stdinPossible)
			}
			return level
		}
		if inv.stdinScript || inv.interactive {
			// Script source or interactive commands: the
			// contents run as code, which may or may not
			// send a request to a host they name.
			return stdinPossible
		}
		return stdinNone
	case isScriptInterpreter(prog):
		inv := parseInterpreterInvocation(prog, r.rest)
		if inv.exits {
			return stdinNone
		}
		if inv.hasCode {
			if !codeReadsStdin(inv.code) && !inv.loopStdin {
				return stdinNone
			}
			if codeMakesHTTPRequest(inv.code) {
				return stdinConfirmed
			}
			return stdinPossible
		}
		if inv.loopStdin || inv.interactive || inv.stdinScript {
			return stdinPossible
		}
		return stdinNone
	case prog == "eval":
		payload, ok := extractEvalPayload(prog, r.rest)
		if !ok {
			return stdinNone
		}
		return shellTextStdinConsumption(payload, depth+1)
	case prog == "adb":
		isShell, remote := adbShellRemoteWords(r.rest)
		if !isShell {
			return stdinNone
		}
		if len(remote) == 0 {
			return stdinPossible
		}
		return shellTextStdinConsumption(joinRemoteWords(remote), depth+1)
	case prog == "find":
		level := stdinNone
		for _, child := range findExecChildren(r.rest) {
			readings, _ := unwrapReadings(child.words)
			for _, childReading := range readings {
				level = maxStdinConsumption(level,
					readingStdinConsumption(childReading, depth+1))
			}
		}
		return level
	case prog == "parallel":
		return parallelStdinConsumption(r.rest, depth)
	case prog == "source" || prog == ".":
		if len(r.rest) > 0 && isStdinAlias(commandWordText(r.rest[0])) {
			return stdinPossible
		}
		return stdinNone
	case prog == "su" || prog == "runuser" || prog == "script":
		for i, w := range r.rest {
			if !w.Literal {
				continue
			}
			if w.Value == "-c" || w.Value == "--command" {
				if i+1 < len(r.rest) && r.rest[i+1].Literal {
					return shellTextStdinConsumption(r.rest[i+1].Value, depth+1)
				}
				return stdinNone
			}
			if val, ok := strings.CutPrefix(w.Value, "--command="); ok {
				return shellTextStdinConsumption(val, depth+1)
			}
		}
		// Otherwise the runner starts a shell on stdin.
		return stdinPossible
	}
	return stdinNone
}

// shellTextHasRequest reports whether shell command text runs a
// request-bearing command at all: an HTTP client, a raw transport,
// a payload or code form that does, or a converted command text
// that does. A bare URL, a comment naming one and an echo of one
// run no request.
func shellTextHasRequest(text string, depth int) bool {
	if depth > stdinConsumptionDepth {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return textMatchesMutatingHTTP(text)
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, _ := unwrapReadings(words)
		for _, r := range readings {
			if nonRequestReading(r) {
				continue
			}
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			switch {
			case httpClientProgs[prog] || rawHTTPTransportProgs[prog]:
				found = true
			case r.commandText:
				found = found || shellTextHasRequest(r.text, depth+1)
			case isShellWrapper(prog):
				if inv := parseShellInvocation(prog, r.rest); inv.hasPayload {
					found = found || shellTextHasRequest(inv.payload, depth+1)
				}
			case isScriptInterpreter(prog):
				if inv := parseInterpreterInvocation(prog, r.rest); inv.hasCode {
					found = found || codeMakesHTTPRequest(inv.code)
				}
			case prog == "eval":
				if payload, ok := extractEvalPayload(prog, r.rest); ok {
					found = found || shellTextHasRequest(payload, depth+1)
				}
			case prog == "adb":
				if isShell, remote := adbShellRemoteWords(r.rest); isShell && len(remote) > 0 {
					found = found || shellTextHasRequest(joinRemoteWords(remote), depth+1)
				}
			case prog == "find":
				for _, child := range findExecChildren(r.rest) {
					found = found || shellTextHasRequest(joinRemoteWords(child.words), depth+1)
				}
			case prog == "parallel":
				for _, child := range parallelChildren(r.rest) {
					found = found || shellTextHasRequest(joinRemoteWords(child.words), depth+1)
				}
			}
		}
		return !found
	})
	return found
}

// classifyScriptText judges script source a shell or interpreter
// reads from stdin by the request it actually makes: a piped or
// heredoc script running curl -X POST charges its host as a
// mutation, one running a GET charges it as a read, and one that
// only prints or comments on a URL charges nothing.
func classifyScriptText(prog, text string, depth int, ctx shellClassifyContext) (hosts []string, mutating, request bool) {
	prog = strings.ToLower(wrapperProgramBase(prog))
	if isShellWrapper(prog) {
		if !shellTextHasRequest(text, 0) {
			return nil, false, false
		}
		subHosts, subMut, _, ok, incomplete, _, _, _, _ := classifyShellCommandCtx(text, depth+1, ctx)
		if !ok {
			extractHostsFromText(text, func(h string) { hosts = append(hosts, h) })
			return hosts, textMatchesMutatingHTTP(text), true
		}
		return subHosts, subMut || incomplete, true
	}
	if !codeMakesHTTPRequest(text) &&
		!scriptPayloadMatchesMutatingHTTP(prog, text, depth, ctx.budget) {
		return nil, false, false
	}
	extractHostsFromText(text, func(h string) { hosts = append(hosts, h) })
	return hosts, scriptPayloadMatchesMutatingHTTP(prog, text, depth, ctx.budget), true
}

func classifyShellCommand(cmd string, depth int) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool, incomplete bool, skippedOnlyVars, otherUseVars map[string]bool) {
	hosts, mutating, skippedNonHTTP, ok, incomplete, skippedOnlyVars, otherUseVars, _, _ =
		classifyShellCommandCtx(cmd, depth, shellClassifyContext{
			files: newPrintedFileState(), budget: newRunnerExpansionBudget(),
		})
	return hosts, mutating, skippedNonHTTP, ok, incomplete, skippedOnlyVars, otherUseVars
}

func classifyShellCommandWithBudget(cmd string, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool, incomplete bool, skippedOnlyVars, otherUseVars map[string]bool, hasLiveHTTP bool) {
	hosts, mutating, skippedNonHTTP, ok, incomplete, skippedOnlyVars, otherUseVars, _, hasLiveHTTP =
		classifyShellCommandCtx(cmd, depth, shellClassifyContext{
			files: newPrintedFileState(), budget: budget,
		})
	return hosts, mutating, skippedNonHTTP, ok, incomplete, skippedOnlyVars, otherUseVars, hasLiveHTTP
}

func classifyShellCommandCtx(cmd string, depth int, ctx shellClassifyContext) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool, incomplete bool, skippedOnlyVars, otherUseVars map[string]bool, externalUseVars map[string]int, hasLiveHTTP bool) {
	budget := ctx.budget
	if budget == nil {
		budget = newRunnerExpansionBudget()
		ctx.budget = budget
	}
	if depth > 3 || strings.TrimSpace(cmd) == "" {
		return nil, false, false, false, false, nil, nil, nil, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil, false, false, false, false, nil, nil, nil, false
	}
	if ctx.files == nil {
		ctx.files = newPrintedFileState()
	}
	printedFiles := ctx.files
	prevDepth := printedFiles.depth
	printedFiles.depth = depth
	defer func() { printedFiles.depth = prevDepth }()

	var extraHosts []string
	// segments holds the rendered text of each statement that was not
	// skipped, split per assignment where a statement only assigns.
	// uses records every variable read, so an assignment whose value
	// feeds only a skipped invocation (DB=...; sqlmap -d "$DB") is not
	// scanned for HTTP hosts either: the assignment sends no HTTP
	// request, and its database URI is not baseline evidence.
	var segments []hostTextSegment
	var uses []shellVarUse
	pos := 0
	// conditionalRanges holds the source spans that may not run, or
	// run in a subshell whose assignments do not persist: branches,
	// loops, function bodies, pipelines and && / || chains, command
	// and process substitutions, subshells, and background jobs. An
	// assignment outside every span runs unconditionally, so a later
	// read cannot reach a parent shell value of the same name. The
	// check is conservative: an assignment inside a span is treated
	// as conditional even when it always runs there.
	type sourceRange struct {
		lo, hi    int
		forClause bool
		// mayNotRun marks a span whose statements may not
		// execute at all (a branch, a loop body, a function
		// body, the right side of && or ||, a background job
		// a later consumer may outrun), as opposed to a span
		// that runs in a subshell whose assignments do not
		// persist (a pipeline stage, a subshell, a command
		// substitution). A file write in the second kind
		// still happens; one in the first is only possible
		// contents.
		mayNotRun bool
	}
	var conditionalRanges []sourceRange
	syntax.Walk(f, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.ForClause:
			conditionalRanges = append(conditionalRanges,
				sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset()),
					forClause: true, mayNotRun: true})
		case *syntax.IfClause, *syntax.WhileClause,
			*syntax.CaseClause, *syntax.FuncDecl:
			conditionalRanges = append(conditionalRanges,
				sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset()),
					mayNotRun: true})
		case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
			conditionalRanges = append(conditionalRanges,
				sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset())})
		case *syntax.BinaryCmd:
			conditionalRanges = append(conditionalRanges,
				sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset()),
					mayNotRun: node.Op == syntax.AndStmt || node.Op == syntax.OrStmt})
		case *syntax.Stmt:
			if node.Background || node.Coprocess {
				conditionalRanges = append(conditionalRanges,
					sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset()),
						mayNotRun: true})
			}
		}
		return true
	})
	// printedFeedsHTTP marks echo and printf statements whose output a
	// later pipeline stage sends as a request: echo URL | xargs curl
	// -X POST and printf 'url=%s\n' URL | curl -X POST -K - name the
	// mutated host only in the printed text. Standalone printed text,
	// and printed text piped to a stage that never reads its stdin
	// as a request (sh -c 'true', python3 -c 'pass', a client whose
	// destination is in its own arguments), names no host.
	printedFeedsHTTP := map[*syntax.Stmt]bool{}
	// printedScriptFeeds marks print statements whose output a
	// later stage runs as script source, with that stage's
	// interpreter: printf 'curl -X POST URL\n' | sh names its
	// host only in the printed text, but the text counts only
	// for the request it actually makes, so it is classified as
	// code instead of charged as a destination. A bare URL or a
	// print-only script names no host.
	printedScriptFeeds := map[*syntax.Stmt]string{}
	consumesCache := map[*syntax.Stmt]stdinConsumption{}
	stageConsumption := func(stmt *syntax.Stmt) stdinConsumption {
		if cached, ok := consumesCache[stmt]; ok {
			return cached
		}
		level := stdinNone
		if !statementReplacesStdin(stmt) {
			level = statementStdinConsumption(stmt)
		}
		consumesCache[stmt] = level
		return level
	}
	// scriptConsumerProg names the interpreter a stage runs its
	// stdin as script source through, when it does.
	scriptConsumerProg := func(stmt *syntax.Stmt) string {
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return ""
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, _ := unwrapReadings(words)
		for _, r := range readings {
			prog := strings.ToLower(wrapperProgramBase(r.prog))
			switch {
			case isShellWrapper(prog):
				if inv := parseShellInvocation(prog, r.rest); inv.stdinScript && !inv.exits {
					return prog
				}
			case isScriptInterpreter(prog):
				if inv := parseInterpreterInvocation(prog, r.rest); inv.stdinScript && !inv.exits {
					return prog
				}
			}
		}
		return ""
	}
	// Flatten each maximal pipeline once, classify each stage once,
	// and compute the suffix consumer flags in a reverse pass.
	// Repeating the suffix search for every nested pipeline prefix
	// made the scan cubic in the number of stages.
	var pipelineStages func(stmt *syntax.Stmt, stages *[]*syntax.Stmt, bins map[*syntax.BinaryCmd]bool)
	pipelineStages = func(stmt *syntax.Stmt, stages *[]*syntax.Stmt, bins map[*syntax.BinaryCmd]bool) {
		if bin, ok := stmt.Cmd.(*syntax.BinaryCmd); ok &&
			(bin.Op == syntax.Pipe || bin.Op == syntax.PipeAll) {
			bins[bin] = true
			pipelineStages(bin.X, stages, bins)
			pipelineStages(bin.Y, stages, bins)
			return
		}
		*stages = append(*stages, stmt)
	}
	seenPipe := map[*syntax.BinaryCmd]bool{}
	// pipeFed marks pipeline stages after the first: their stdin is
	// the pipe, not the stdin this command inherited, so a heredoc
	// feeding the pipeline is not charged to a later stage that
	// reads stdin for a different request.
	pipeFed := map[*syntax.Stmt]bool{}
	// pipePrev is the stage feeding each pipe-fed stage, and
	// pipeStdout records what a stage writes to the pipe when the
	// guard can read it: printed text, and a cat or tee copy of its
	// stdin or of a printed file it names. A later stage's stdin is
	// that upstream output, not an empty source and not the stdin
	// this command inherited, so printf ... | cat > req.cfg records
	// the printed request under req.cfg for its consumer.
	pipePrev := map[*syntax.Stmt]*syntax.Stmt{}
	type pipeContents struct {
		hosts, possibleHosts, vars, possibleVars []string
		externalVars, possibleExternalVars       []printedVarUse
		text, possibleText                       string
	}
	pipeStdout := map[*syntax.Stmt]pipeContents{}
	syntax.Walk(f, func(n syntax.Node) bool {
		bin, ok := n.(*syntax.BinaryCmd)
		if !ok || (bin.Op != syntax.Pipe && bin.Op != syntax.PipeAll) || seenPipe[bin] {
			return true
		}
		var stages []*syntax.Stmt
		pipelineStages(&syntax.Stmt{Cmd: bin}, &stages, seenPipe)
		for i, stage := range stages[1:] {
			pipeFed[stage] = true
			pipePrev[stage] = stages[i]
		}
		laterConsumes := false
		laterScriptProg := ""
		for i := len(stages) - 1; i >= 0; i-- {
			if laterConsumes || laterScriptProg != "" {
				// A compound stage (a loop or group) feeds
				// the pipe from the prints inside it, so
				// those statements carry the mark too.
				syntax.Walk(stages[i], func(n syntax.Node) bool {
					if inner, ok := n.(*syntax.Stmt); ok {
						if laterConsumes {
							printedFeedsHTTP[inner] = true
						} else {
							printedScriptFeeds[inner] = laterScriptProg
						}
					}
					return true
				})
			}
			switch stageConsumption(stages[i]) {
			case stdinConfirmed:
				laterConsumes = true
			case stdinPossible:
				if prog := scriptConsumerProg(stages[i]); prog != "" {
					laterScriptProg = prog
				}
			}
		}
		return true
	})
	// stmtConditional reports whether a statement may not run, or
	// runs where its file writes do not certainly replace what was
	// there: inside a conditional span, or inside an invocation
	// that was itself conditional.
	stmtConditional := func(stmt *syntax.Stmt) bool {
		if ctx.conditional {
			return true
		}
		offset := int(stmt.Pos().Offset())
		for _, r := range conditionalRanges {
			if offset >= r.lo && offset < r.hi {
				return true
			}
		}
		return false
	}
	// stmtMayNotRun reports whether a statement may not execute at
	// all, so a file write it makes is only possible contents. A
	// pipeline stage, a subshell and a command substitution run
	// even though their assignments do not persist, so their
	// writes stay certain. ctx.conditional carries the same
	// may-not-run verdict from the invoking statement.
	stmtMayNotRun := func(stmt *syntax.Stmt) bool {
		if ctx.conditional {
			return true
		}
		offset := int(stmt.Pos().Offset())
		for _, r := range conditionalRanges {
			if r.mayNotRun && offset >= r.lo && offset < r.hi {
				return true
			}
		}
		return false
	}
	// stmtStdin resolves a statement's stdin: its own descriptor 0
	// redirect when it has one, the upstream pipeline stage's
	// recorded output when a pipe feeds it, and otherwise the
	// stdin this command inherited. Inherited stdin stays out of
	// a pipe-fed stage; the upstream contents take its place.
	stmtStdin := func(stmt *syntax.Stmt) (hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, text, possibleText string) {
		if h, ph, v, pv, ev, pev, t, pt, present := printedFiles.stdinSourceFull(stmt); present {
			return h, ph, v, pv, ev, pev, t, pt
		}
		if pipeFed[stmt] {
			up := pipeStdout[pipePrev[stmt]]
			return up.hosts, up.possibleHosts, up.vars, up.possibleVars,
				up.externalVars, up.possibleExternalVars, up.text, up.possibleText
		}
		return ctx.stdinHosts, ctx.stdinPossibleHosts, ctx.stdinVars, ctx.stdinPossibleVars,
			ctx.stdinExternalVars, ctx.stdinPossibleExternalVars, ctx.stdinText, ctx.stdinPossibleText
	}
	// recordPipeStdout stores what a statement writes to its
	// stdout for the next pipeline stage. A statement that may
	// not run contributes only possible contents.
	recordPipeStdout := func(stmt *syntax.Stmt, contents pipeContents) {
		if stmtMayNotRun(stmt) {
			contents.possibleHosts = append(contents.possibleHosts, contents.hosts...)
			contents.hosts = nil
			contents.possibleVars = append(contents.possibleVars, contents.vars...)
			contents.vars = nil
			contents.possibleExternalVars = append(contents.possibleExternalVars, contents.externalVars...)
			contents.externalVars = nil
			if contents.text != "" {
				contents.possibleText = joinRetainedText(printedFiles.budget(), contents.possibleText, contents.text, true)
				contents.text = ""
			}
		}
		pipeStdout[stmt] = contents
	}
	// augmentPrintedFiles captures, into each record written since
	// the last augment, the hosts of the assignment that supplied
	// a variable the print read. The file retains the value it was
	// written with, so its dependency is that assignment, not a
	// later assignment of the same name a consumer position would
	// resolve to, and not an assignment made after the write. A
	// variable no assignment here supplies stays on the record, so
	// a caller whose assignment supplied it is still charged when
	// the file is consumed. Records a nested shell or converted
	// reading wrote are captured here, against this shell's
	// assignments and the prefix or wrapper assignments supplied
	// to that statement, before any later reassignment.
	augmentSeq := 0
	if printedFiles.seq != nil {
		augmentSeq = *printedFiles.seq
	}
	// resolveVarHosts is memoized per snapshot of segments, uses and
	// pos: an assignment referencing the previous one twice otherwise
	// re-resolves the whole chain at every reference, doubling the
	// work per assignment. The seen set is part of the key, since a
	// name already on the resolution path resolves differently from
	// the same name at the same boundary off it. Any new segment or
	// use, or a new statement position, clears the cache.
	type resolveKey struct {
		name      string
		beforeIdx int
		seen      string
	}
	type resolveResult struct {
		hosts    []string
		resolved bool
	}
	resolveCache := map[resolveKey]resolveResult{}
	cacheSegLen, cacheUseLen, cachePos := -1, -1, -1
	var resolveVarHosts func(name string, beforeIdx int, seen map[string]bool) ([]string, bool)
	resolveVarHosts = func(name string, beforeIdx int, seen map[string]bool) ([]string, bool) {
		if seen[name] {
			return nil, false
		}
		if cacheSegLen != len(segments) || cacheUseLen != len(uses) || cachePos != pos {
			resolveCache = map[resolveKey]resolveResult{}
			cacheSegLen, cacheUseLen, cachePos = len(segments), len(uses), pos
		}
		seenNames := make([]string, 0, len(seen))
		for n := range seen {
			seenNames = append(seenNames, n)
		}
		slices.Sort(seenNames)
		key := resolveKey{name: name, beforeIdx: beforeIdx, seen: strings.Join(seenNames, "\x00")}
		if cached, ok := resolveCache[key]; ok {
			return append([]string(nil), cached.hosts...), cached.resolved
		}
		seen[name] = true
		defer delete(seen, name)
		var candidates []int
		lastOverwrites := -1
		for i := 0; i < beforeIdx && i < len(segments); i++ {
			seg := segments[i]
			if seg.assignVar != name {
				continue
			}
			if seg.temporary && seg.pos != pos {
				continue
			}
			candidates = append(candidates, i)
			if seg.overwrites {
				lastOverwrites = i
			}
		}
		var hosts []string
		resolved := lastOverwrites >= 0
		for _, i := range candidates {
			if lastOverwrites >= 0 && i < lastOverwrites {
				continue
			}
			if segments[i].temporary && segments[i].pos == pos {
				resolved = true
			}
			extractHostsFromText(segments[i].text, func(h string) {
				hosts = appendUniqueStrings(hosts, h)
			})
			for _, use := range uses {
				if use.segment == i {
					depHosts, depResolved := resolveVarHosts(use.name, i, seen)
					hosts = appendUniqueStrings(hosts, depHosts...)
					if !depResolved {
						resolved = false
					}
				}
			}
		}
		resolveCache[key] = resolveResult{
			hosts: append([]string(nil), hosts...), resolved: resolved,
		}
		return hosts, resolved
	}
	augmentPrintedFiles := func(call *syntax.CallExpr, wrappers []callWord) {
		type extraAssign struct {
			hosts []string
			vars  []string
		}
		extra := map[string]extraAssign{}
		if call != nil {
			for _, a := range call.Assigns {
				if a.Name == nil {
					continue
				}
				var hosts []string
				extractHostsFromText(renderAssignSegment(a), func(h string) { hosts = append(hosts, h) })
				extra[a.Name.Value] = extraAssign{
					hosts: hosts,
					vars:  collectParamRefs(assignValueWords(a)...),
				}
			}
		}
		for _, w := range wrappers {
			if !w.AssignLike {
				continue
			}
			m := shellAssignNameRe.FindStringSubmatch(w.Value)
			if m == nil {
				continue
			}
			var hosts []string
			extractHostsFromText(w.Value, func(h string) { hosts = append(hosts, h) })
			vars := envParamRefs(w)
			if w.word != nil {
				vars = append(vars, collectParamRefs(w.word)...)
			}
			extra[m[1]] = extraAssign{hosts: hosts, vars: vars}
		}
		capture := func(name string) ([]string, bool) {
			if ex, ok := extra[name]; ok {
				hosts := append([]string(nil), ex.hosts...)
				resolved := true
				for _, dep := range ex.vars {
					depHosts, depResolved := resolveVarHosts(dep, len(segments), map[string]bool{name: true})
					hosts = append(hosts, depHosts...)
					if !depResolved {
						resolved = false
					}
				}
				return hosts, resolved
			}
			return resolveVarHosts(name, len(segments), map[string]bool{})
		}
		for key, rec := range printedFiles.files {
			changed := false
			for name, ref := range rec.vars {
				if ref.seq <= augmentSeq || ref.resolved {
					continue
				}
				hosts, resolved := capture(name)
				if len(hosts) > 0 {
					rec.hosts = appendUniqueStrings(rec.hosts, hosts...)
				}
				ref.parentDepth = depth
				ref.resolved = resolved
				rec.vars[name] = ref
				changed = true
			}
			for name, ref := range rec.possibleVars {
				if ref.seq <= augmentSeq || ref.resolved {
					continue
				}
				hosts, resolved := capture(name)
				if len(hosts) > 0 {
					rec.possibleHosts = appendUniqueStrings(rec.possibleHosts, hosts...)
				}
				ref.parentDepth = depth
				ref.resolved = resolved
				rec.possibleVars[name] = ref
				changed = true
			}
			if changed {
				printedFiles.files[key] = rec
			}
		}
		if printedFiles.seq != nil {
			augmentSeq = *printedFiles.seq
		}
	}
	// readingFiles is the printed-file state one converted reading
	// runs against: a remote reading gets a fresh map, a local one
	// shares this map, and a gdb --cd or make -C directory moves
	// where its relative names resolve, against this directory. A
	// directory only known when the command runs leaves the cwd
	// unknown, so lookup falls back to the base name.
	readingFiles := func(r wrappedCommand) *printedFileState {
		if r.remote {
			// A fresh map for the remote filesystem,
			// but the retained-text budget is shared:
			// copying contents into a remote reading
			// is still this classification's
			// allocation.
			fresh := newPrintedFileState()
			fresh.textBudget = printedFiles.budget()
			return fresh
		}
		rFiles := printedFiles.clone()
		switch {
		case r.dirUnknown:
			rFiles.cwd = printedUnknownCwd
		case r.dir != "":
			if key, unresolved, uncertain := printedFiles.resolvePrintedPath(r.dir); unresolved || uncertain {
				rFiles.cwd = printedUnknownCwd
			} else {
				rFiles.cwd = key
			}
		}
		return rFiles
	}
	// copyContents is what a cat or tee statement writes to its
	// stdout and its output files: tee copies its stdin, cat copies
	// the files it names (its stdin for a - operand, and when it
	// names no file). ok is false for a cat or tee option it does
	// not have, which makes it exit without copying anything, so a
	// rejected tee invocation supplies no certain contents to a
	// later read through its stdout or its operands.
	copyContents := func(stmt *syntax.Stmt, prog string, rest []callWord) (contents pipeContents, ok bool) {
		stdinHosts, stdinPossibleHosts, stdinVars, stdinPossibleVars,
			stdinExternalVars, stdinPossibleExternalVars, stdinText, stdinPossibleText := stmtStdin(stmt)
		stdin := pipeContents{
			hosts: stdinHosts, possibleHosts: stdinPossibleHosts,
			vars: stdinVars, possibleVars: stdinPossibleVars,
			externalVars: stdinExternalVars, possibleExternalVars: stdinPossibleExternalVars,
			text: stdinText, possibleText: stdinPossibleText,
		}
		if prog == "tee" {
			if _, _, valid := teeOperands(rest); !valid {
				return pipeContents{}, false
			}
			return stdin, true
		}
		operands, ok := catOperands(rest)
		if !ok {
			return pipeContents{}, false
		}
		if len(operands) == 0 {
			return stdin, true
		}
		// Each operand appends its complete retained
		// contents, so cat f f > g doubles the text and
		// repeating it allocates exponentially. The joins
		// are bounded per content and against the
		// classification budget, and the host and
		// variable lists dedupe, so the copy stays linear.
		// On overflow the hosts still travel with the
		// contents and the classification reports
		// incomplete instead of silently truncating.
		for _, operand := range operands {
			if operand == "-" {
				contents.hosts = appendUniqueStrings(contents.hosts, stdin.hosts...)
				contents.possibleHosts = appendUniqueStrings(contents.possibleHosts, stdin.possibleHosts...)
				contents.vars = appendUniqueStrings(contents.vars, stdin.vars...)
				contents.possibleVars = appendUniqueStrings(contents.possibleVars, stdin.possibleVars...)
				contents.externalVars = appendUniqueExternalVars(contents.externalVars, stdin.externalVars...)
				contents.possibleExternalVars = appendUniqueExternalVars(contents.possibleExternalVars, stdin.possibleExternalVars...)
				contents.text = joinRetainedText(printedFiles.budget(), contents.text, stdin.text, true)
				contents.possibleText = joinRetainedText(printedFiles.budget(), contents.possibleText, stdin.possibleText, true)
				continue
			}
			h, ph, v, pv, ev, pev, t, pt := printedFiles.lookupContents(operand)
			contents.hosts = appendUniqueStrings(contents.hosts, h...)
			contents.possibleHosts = appendUniqueStrings(contents.possibleHosts, ph...)
			contents.vars = appendUniqueStrings(contents.vars, v...)
			contents.possibleVars = appendUniqueStrings(contents.possibleVars, pv...)
			contents.externalVars = appendUniqueExternalVars(contents.externalVars, ev...)
			contents.possibleExternalVars = appendUniqueExternalVars(contents.possibleExternalVars, pev...)
			contents.text = joinRetainedText(printedFiles.budget(), contents.text, t, true)
			contents.possibleText = joinRetainedText(printedFiles.budget(), contents.possibleText, pt, true)
		}
		return contents, true
	}
	contentsEmpty := func(c pipeContents) bool {
		return len(c.hosts) == 0 && len(c.possibleHosts) == 0 &&
			len(c.vars) == 0 && len(c.possibleVars) == 0 &&
			len(c.externalVars) == 0 && len(c.possibleExternalVars) == 0 &&
			c.text == "" && c.possibleText == ""
	}
	// applyRedirectWrites records what a non-print statement's
	// output redirects and tee operands do to printed files before
	// it runs: a truncating redirect replaces the contents with
	// what the command writes, which the guard cannot read except
	// when cat or tee copies its input there, and an append keeps
	// the earlier contents. Descriptor duplication is resolved
	// first, so cat <input 3>req.cfg 1>&3 records req.cfg, and a
	// truncating redirect descriptor 1 no longer points at still
	// emptied its file. A statement that may not run leaves its
	// writes as possible contents and demotes what its truncations
	// may have replaced. Truncations apply before copied contents
	// are resolved: the shell opens output redirects, and tee
	// opens its operands, before the command reads, so
	// cat urls.txt > urls.txt copies an empty file and records no
	// stale host, while a copy between distinct files is preserved.
	applyRedirectWrites := func(stmt *syntax.Stmt, prog string, rest []callWord) {
		prog = strings.ToLower(wrapperProgramBase(prog))
		dest, truncated := statementStdout(stmt)
		conditional := stmtMayNotRun(stmt)
		for _, name := range truncated {
			printedFiles.invalidate(name, conditional)
		}
		var teeFiles []string
		var teeAppend bool
		if prog == "tee" {
			var valid bool
			teeFiles, teeAppend, valid = teeOperands(rest)
			if valid && !teeAppend {
				for _, name := range teeFiles {
					if name == "-" {
						// A literal - file may or
						// may not be truncated,
						// per teeOperands.
						printedFiles.invalidate(name, true)
					} else if !slices.Contains(truncated, name) {
						printedFiles.invalidate(name, conditional)
					}
				}
			}
		}
		copies := prog == "cat" || prog == "tee"
		var contents pipeContents
		if copies {
			var ok bool
			contents, ok = copyContents(stmt, prog, rest)
			copies = ok
		}
		if copies && dest.file != "" {
			if contentsEmpty(contents) {
				if !dest.append {
					printedFiles.invalidate(dest.file, conditional)
				}
			} else {
				printedFiles.write(dest.file, contents.hosts, contents.possibleHosts,
					contents.vars, contents.possibleVars,
					contents.externalVars, contents.possibleExternalVars,
					dest.append && !slices.Contains(truncated, dest.file), conditional,
					contents.text, contents.possibleText)
			}
		}
		if prog == "tee" && copies {
			for _, name := range teeFiles {
				if name == dest.file {
					continue
				}
				if contentsEmpty(contents) {
					if !teeAppend && name != "-" {
						printedFiles.invalidate(name, conditional)
					}
					continue
				}
				if name == "-" {
					// GNU tee writes the literal -
					// file; BusyBox and older GNU tee
					// write stdout instead, so the
					// copied contents are only
					// possible in that file. A
					// truncating write also leaves
					// the prior contents possible,
					// which the conditional write
					// path records.
					teeText := joinRetainedText(printedFiles.budget(), contents.possibleText, contents.text, false)
					printedFiles.write(name, nil,
						append(append([]string(nil), contents.possibleHosts...), contents.hosts...),
						nil, append(append([]string(nil), contents.possibleVars...), contents.vars...),
						nil, append(append([]printedVarUse(nil), contents.possibleExternalVars...), contents.externalVars...),
						teeAppend, conditional || !teeAppend, "", teeText)
					continue
				}
				printedFiles.write(name, contents.hosts, contents.possibleHosts,
					contents.vars, contents.possibleVars,
					contents.externalVars, contents.possibleExternalVars,
					teeAppend && !slices.Contains(truncated, name), conditional,
					contents.text, contents.possibleText)
			}
		}
	}
	// addSegment records a non-assignment segment, or a temporary
	// value supplied to one statement when assignVar is set (a
	// prefix assignment, an env wrapper assignment, or a nested
	// shell positional argument).
	addSegment := func(text, assignVar string) int {
		segments = append(segments, hostTextSegment{
			text: text, assignVar: assignVar, pos: pos,
			temporary: assignVar != "",
		})
		return len(segments) - 1
	}
	// loopOverwrites reports whether a loop item assignment at
	// offset definitely replaces the previous value: the item list
	// guarantees at least one iteration, and the loop itself is not
	// inside any conditional span other than its own for clause, so
	// it runs and the last item persists after it.
	loopOverwrites := func(offset int, items []*syntax.Word) bool {
		guaranteed := false
		for _, item := range items {
			if wordGuaranteesField(item) {
				guaranteed = true
				break
			}
		}
		if !guaranteed {
			return false
		}
		own := -1
		for i, r := range conditionalRanges {
			if r.forClause && offset >= r.lo && offset < r.hi &&
				(own < 0 || r.hi-r.lo < conditionalRanges[own].hi-conditionalRanges[own].lo) {
				own = i
			}
		}
		for i, r := range conditionalRanges {
			if i != own && offset >= r.lo && offset < r.hi {
				return false
			}
		}
		return true
	}
	// addAssignSegment records an assignment segment; offset is the
	// assignment source offset, used to tell unconditional plain
	// assignments from conditional ones. loopCertain marks a loop
	// item assignment that definitely overwrites, per
	// loopOverwrites.
	addAssignSegment := func(text, assignVar string, offset int, plain, loopCertain bool) int {
		unconditional := plain && offset >= 0
		if unconditional {
			for _, r := range conditionalRanges {
				if offset >= r.lo && offset < r.hi {
					unconditional = false
					break
				}
			}
		}
		segments = append(segments, hostTextSegment{
			text: text, assignVar: assignVar, pos: pos,
			plainAssign: plain, unconditional: unconditional,
			overwrites: unconditional || (plain && loopCertain),
		})
		return len(segments) - 1
	}
	addUses := func(refs []string, skipped bool, segment int) {
		for _, ref := range refs {
			uses = append(uses, shellVarUse{name: ref, pos: pos, skipped: skipped, segment: segment})
		}
	}
	// addExternalUses records printed-file variable dependencies a
	// consumer charged. One whose producing assignment was checked
	// at or above this shell is an external use, so an assignment
	// made after the write does not keep its segment alive. One
	// checked only inside a deeper reading may still be supplied
	// by an assignment here, so it is an ordinary use.
	addExternalUses := func(externalVars []printedVarUse) {
		for _, v := range externalVars {
			if v.parentDepth <= depth || v.resolved {
				uses = append(uses, shellVarUse{
					name: v.name, pos: pos, segment: -1,
					external: true, parentDepth: v.parentDepth,
					resolved: v.resolved,
				})
			} else {
				uses = append(uses, shellVarUse{name: v.name, pos: pos, segment: -1})
			}
		}
	}
	// addPrefixAssignSegments splits the prefix assignments of a
	// nested shell statement into one segment each, so a value read
	// only by a skipped preview inside the payload is filtered like
	// any other assignment. It returns the segment index per prefix
	// assignment, for tying the value reads to their segment.
	addPrefixAssignSegments := func(call *syntax.CallExpr) []int {
		idxs := make([]int, len(call.Assigns))
		for i, a := range call.Assigns {
			if a.Name == nil {
				idxs[i] = -1
				continue
			}
			idxs[i] = addSegment(renderAssignSegment(a), a.Name.Value)
		}
		return idxs
	}
	// addWrapperWords handles the words unwrapWrapperWords stripped
	// before the nested shell or eval program (env assignments,
	// timeout durations, sudo options). It returns the assignment
	// names among them, whose values the payload reads as local
	// values. When segment is set, each word also becomes a host
	// segment, assignments under their variable name, so a value
	// supplied through a wrapper is filtered by payload reads the
	// same way as a prefix assignment.
	addWrapperWords := func(wrappers []callWord, segment bool) map[string]bool {
		localNames := map[string]bool{}
		for _, w := range wrappers {
			text := w.Value
			if !w.Literal && w.word != nil {
				text = renderWordShallow(w.word)
			}
			if w.AssignLike {
				if m := shellAssignNameRe.FindStringSubmatch(text); m != nil {
					localNames[m[1]] = true
					if segment {
						idx := addSegment(text, m[1])
						addUses(envParamRefs(w), false, idx)
						if w.word != nil {
							addUses(collectParamRefs(w.word), false, idx)
						}
					}
					continue
				}
			}
			if segment {
				addSegment(text, "")
				addUses(envParamRefs(w), false, -1)
				if w.word != nil {
					addUses(collectParamRefs(w.word), false, -1)
				}
			}
		}
		return localNames
	}
	// addPayloadUses records how a nested sh -c or eval payload reads
	// variables, plus the prefix assignment and heredoc reads of the
	// outer statement itself. positionalCount is the number of
	// positional arguments supplied to a nested shell, or -1 for
	// eval, whose positional parameters are the current shell ones.
	// Reads of supplied positional parameters and prefix assignment
	// values are local to the statement, not reads of parent
	// variables. assignSegIdx, when set, ties each prefix assignment
	// value read to its segment.
	addPayloadUses := func(call *syntax.CallExpr, stmt *syntax.Stmt, subSkippedOnly, subOther map[string]bool, subExternal map[string]int, positionalCount int, assignSegIdx []int, localNames map[string]bool) {
		prefixNames := map[string]bool{}
		for _, a := range call.Assigns {
			if a.Name != nil {
				prefixNames[a.Name.Value] = true
			}
		}
		record := func(name string, skipped bool) {
			if positionalCount >= 0 && (name == "@" || name == "*") {
				// $@ and $* read every supplied positional
				// argument.
				for i := 1; i <= positionalCount; i++ {
					uses = append(uses, shellVarUse{
						name: strconv.Itoa(i), pos: pos,
						skipped: skipped, segment: -1, local: true,
					})
				}
				return
			}
			local := prefixNames[name] || localNames[name] ||
				(positionalCount >= 0 && isPositionalName(name))
			uses = append(uses, shellVarUse{
				name: name, pos: pos, skipped: skipped,
				segment: -1, local: local,
			})
		}
		for name := range subOther {
			record(name, false)
		}
		for name := range subSkippedOnly {
			record(name, true)
		}
		for name, parentDepth := range subExternal {
			uses = append(uses, shellVarUse{
				name: name, pos: pos, segment: -1,
				external: true, parentDepth: parentDepth,
			})
		}
		if assignSegIdx != nil {
			for i, a := range call.Assigns {
				addUses(collectParamRefs(assignValueWords(a)...), false, assignSegIdx[i])
				if a.Append && a.Name != nil {
					// URL+=value also reads the previous value.
					addUses([]string{a.Name.Value}, false, assignSegIdx[i])
				}
			}
		} else {
			var words []*syntax.Word
			for _, a := range call.Assigns {
				words = append(words, assignValueWords(a)...)
			}
			addUses(collectParamRefs(words...), false, -1)
		}
		// Heredoc and here-string variables are not recorded
		// here: they count only when the payload actually
		// consumes its stdin through a request, which the inner
		// classification reports through its other-use
		// variables. A heredoc a printed command merely carries
		// charges no assignment.
	}
	// addAssignmentSegments splits an assignment-only statement or an
	// assignment builtin into one segment per assignment, recording the
	// variables each value reads. Append and bare-name forms also read
	// the previous value.
	addAssignList := func(assigns []*syntax.Assign) {
		for _, a := range assigns {
			if a.Name == nil {
				// A naked declare argument: an option or a value
				// built at run time, not an assignment segment.
				addSegment(renderWordShallow(a.Value), "")
				addUses(collectParamRefs(assignValueWords(a)...), false, -1)
				continue
			}
			idx := addAssignSegment(renderAssignSegment(a), a.Name.Value,
				int(a.Pos().Offset()), !a.Append && !a.Naked, false)
			addUses(collectParamRefs(assignValueWords(a)...), false, idx)
			if a.Append || a.Naked {
				addUses([]string{a.Name.Value}, false, idx)
			}
		}
	}
	addAssignmentSegments := func(call *syntax.CallExpr, words []callWord, stmt *syntax.Stmt) {
		if len(call.Args) == 0 {
			addAssignList(call.Assigns)
		} else {
			addAssignList(call.Assigns)
			for i, w := range words[1:] {
				text := w.Value
				if !w.Literal && w.word != nil {
					text = renderWordShallow(w.word)
				}
				m := shellAssignNameRe.FindStringSubmatch(text)
				if m == nil {
					addSegment(text, "")
					continue
				}
				idx := addAssignSegment(text, m[1],
					int(call.Args[i+1].Pos().Offset()), m[2] == "=", false)
				if call.Args[i+1] != nil {
					addUses(collectParamRefs(call.Args[i+1]), false, idx)
				}
				if m[2] != "=" {
					// DB+=value and bare DB read the previous value.
					addUses([]string{m[1]}, false, idx)
				}
			}
		}
		if stmt != nil {
			for _, r := range stmt.Redirs {
				if w := redirInlineWord(r); w != nil {
					addSegment(renderWordShallow(w), "")
				}
			}
		}
	}
	addHeredocSegments := func(stmt *syntax.Stmt) {
		for _, r := range stmt.Redirs {
			if w := redirInlineWord(r); w != nil {
				addSegment(renderWordShallow(w), "")
			}
		}
	}

	prints := terminalPrints(f)
	// A function named echo or printf replaces the builtin, an
	// exec redirect sends later prints to its file, and exported
	// variables are readable by any external program the shell
	// runs, so none of those reads as unused print.
	printFuncs := map[string]bool{}
	type execRedir struct {
		offset int
		file   string
	}
	var execRedirs []execRedir
	type exportedVar struct {
		offset int
		name   string
	}
	var exportedVars []exportedVar
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.FuncDecl:
			if x.Name != nil && (x.Name.Value == "echo" || x.Name.Value == "printf") {
				printFuncs[x.Name.Value] = true
			}
		case *syntax.DeclClause:
			if x.Variant != nil && x.Variant.Value == "export" {
				for _, a := range append(x.Assigns, x.Args...) {
					if a.Name != nil {
						exportedVars = append(exportedVars, exportedVar{int(x.Pos().Offset()), a.Name.Value})
					}
				}
			}
		case *syntax.Stmt:
			if call, ok := x.Cmd.(*syntax.CallExpr); ok && len(call.Args) >= 1 && len(call.Args) <= 2 {
				if w := callWordOf(call.Args[len(call.Args)-1]); w.Literal && w.Value == "exec" {
					for _, r := range x.Redirs {
						if name, ok := redirectFileName(r); ok &&
							(r.Op == syntax.RdrOut || r.Op == syntax.AppOut || r.Op == syntax.ClbOut) {
							execRedirs = append(execRedirs, execRedir{int(x.Pos().Offset()), name})
						}
					}
				}
			}
		}
		return true
	})
	syntax.Walk(f, func(n syntax.Node) bool {
		if wi, ok := n.(*syntax.WordIter); ok {
			// Loop items assign the loop variable, so they filter
			// like any other assignment: items feeding only a
			// skipped invocation are not HTTP evidence, and a
			// later loop reusing the name is judged on its own
			// uses.
			pos++
			if wi.Name != nil {
				for _, item := range wi.Items {
					offset := int(item.Pos().Offset())
					idx := addAssignSegment(renderWordShallow(item), wi.Name.Value,
						offset, true, loopOverwrites(offset, wi.Items))
					addUses(collectParamRefs(item), false, idx)
				}
			}
			return true
		}
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		if decl, ok := stmt.Cmd.(*syntax.DeclClause); ok {
			// export, readonly, declare, local, and typeset parse
			// as a declare clause, one assignment per argument.
			pos++
			applyRedirectWrites(stmt, "", nil)
			addAssignList(decl.Assigns)
			addAssignList(decl.Args)
			addHeredocSegments(stmt)
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			// A redirect-only statement (> urls.txt) still
			// truncates its file.
			if len(stmt.Redirs) > 0 {
				applyRedirectWrites(stmt, "", nil)
			}
			// A compound stage a pipe or redirect feeds
			// (cat urls.txt | while read u; do curl -X
			// POST "$u"; done, { xargs curl -X POST; } <
			// urls.txt) carries its stdin into inner
			// commands the walk judges against inherited
			// stdin instead, so the contents charge here
			// when the compound ties them to a request.
			if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); pipeFed[stmt] || ownStdin {
				if statementStdinConsumption(stmt) == stdinConfirmed {
					cHosts, cPossibleHosts, cVars, cPossibleVars,
						cExternalVars, cPossibleExternalVars, _, _ := stmtStdin(stmt)
					// The compound body does not render
					// shallowly, so whether its child
					// request mutates, and with it
					// whether possible contents charge,
					// is judged from the children. A
					// read-only child still credits no
					// baseline from possible contents.
					compoundMutating := compoundChildMutating(stmt, depth, budget)
					extraHosts = append(extraHosts, cHosts...)
					addUses(cVars, false, -1)
					addExternalUses(cExternalVars)
					if compoundMutating {
						mutating = true
						extraHosts = append(extraHosts, cPossibleHosts...)
						addUses(cPossibleVars, false, -1)
						addExternalUses(cPossibleExternalVars)
					}
				}
			}
			return true
		}
		pos++
		if len(call.Args) == 0 {
			// Assignment-only statement (e.g. OUT=$(adb ...) or URL=https://...).
			applyRedirectWrites(stmt, "", nil)
			addAssignmentSegments(call, nil, stmt)
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, readingsIncomplete := unwrapReadings(words)
		prog, rest, wrappers := readings[0].prog, readings[0].rest, readings[0].wrappers
		refs := slices.Concat(callParamRefs(call, stmt), envParamRefs(wrappers...), envParamRefs(rest...))
		shallow := renderStmtShallow(stmt)
		if slices.ContainsFunc(readings, func(r wrappedCommand) bool { return r.commandText }) {
			// ssh, gdb and make readings are judged in their own
			// context, not by the wrapper statement: hosts come
			// from the commands they run, so the ssh destination
			// and a printed request in one reading are not
			// charged to another, and an invocation with no
			// explicit command names no host at all. Marking the
			// statement skipped makes this host list the one the
			// caller uses, instead of rescanning the whole
			// rendered command. Readings left out stay
			// conservative: a mutation of every host named.
			skippedNonHTTP = true
			otherVars := map[string]bool{}
			skippedVars := map[string]bool{}
			applyRedirectWrites(stmt, prog, rest)
			stdinHosts, stdinPossibleHosts, stdinVars, stdinPossibleVars,
				stdinExternalVars, stdinPossibleExternalVars, stdinText, stdinPossibleText := stmtStdin(stmt)
			var externalVars []printedVarUse
			for _, r := range readings {
				if r.text != "" {
					// The reading runs in its own filesystem
					// context: a local command (gdb, make, an
					// ssh proxy or local command) shares the
					// printed files here, in execution order,
					// so a write in an earlier reading feeds a
					// later one, while a remote command gets a
					// fresh map so no local file describes a
					// remote one and no remote write feeds a
					// later local consumer. Stdin crosses
					// either way, resolved from this
					// statement's redirects, and is charged
					// only where a real HTTP consumer inside
					// the reading reads it.
					rCtx := shellClassifyContext{
						files:                     readingFiles(r),
						stdinHosts:                stdinHosts,
						stdinPossibleHosts:        stdinPossibleHosts,
						stdinText:                 stdinText,
						stdinPossibleText:         stdinPossibleText,
						stdinVars:                 stdinVars,
						stdinPossibleVars:         stdinPossibleVars,
						stdinExternalVars:         stdinExternalVars,
						stdinPossibleExternalVars: stdinPossibleExternalVars,
						conditional:               stmtMayNotRun(stmt),
						budget:                    budget,
					}
					rHosts, rMut, rOther, rSkipped, rExternal := convertedReadingAction(r, depth, rCtx)
					extraHosts = append(extraHosts, rHosts...)
					mutating = mutating || rMut
					if xs := xargsWrapperState(r.wrappers); xs.present && !xs.exits &&
						!xs.argFile && argumentReadingConsumes(r, depth, xs.replace, xs.hasReplace) {
						// An xargs parent feeds this
						// converted command its input
						// lines as arguments appended
						// to the command text, not as
						// its stdin, so the conversion
						// must not lose that provenance:
						// xargs ssh jump curl -X POST
						// mutates the host the lines
						// name.
						extraHosts = append(extraHosts, stdinHosts...)
						for _, name := range stdinVars {
							otherVars[name] = true
						}
						externalVars = append(externalVars, stdinExternalVars...)
						if rMut {
							extraHosts = append(extraHosts, stdinPossibleHosts...)
							for _, name := range stdinPossibleVars {
								otherVars[name] = true
							}
							externalVars = append(externalVars, stdinPossibleExternalVars...)
						}
						if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] && ctx.stdinConsumed != nil {
							*ctx.stdinConsumed = true
						}
					}
					for name := range rOther {
						otherVars[name] = true
					}
					for name := range rSkipped {
						skippedVars[name] = true
					}
					externalVars = append(externalVars, rExternal...)
					continue
				}
				if r.commandText {
					continue
				}
				// An alternative wrapper interpretation of the
				// same words, judged by its own command line.
				altText := joinRemoteWords(slices.Concat([]callWord{{Value: r.prog, Literal: true}}, r.rest))
				altMutating := readingMutatesHTTP(r, altText, nil, depth, budget)
				if altMutating {
					mutating = true
					addSegment(shallow, "")
					addUses(refs, false, -1)
				} else if httpClientProgs[strings.ToLower(r.prog)] || isScriptInterpreter(strings.ToLower(r.prog)) {
					extractHostsFromText(altText, func(h string) { extraHosts = append(extraHosts, h) })
				}
				if httpClientProgs[strings.ToLower(r.prog)] {
					inputHosts, inputVars, inputExternalVars := consumeReadingInputs(shellClassifyContext{
						files: readingFiles(r), stdinHosts: stdinHosts,
						stdinPossibleHosts: stdinPossibleHosts,
						stdinVars:          stdinVars, stdinPossibleVars: stdinPossibleVars,
						stdinExternalVars:         stdinExternalVars,
						stdinPossibleExternalVars: stdinPossibleExternalVars,
					}, r.prog, r.rest, altMutating)
					extraHosts = append(extraHosts, inputHosts...)
					for _, name := range inputVars {
						otherVars[name] = true
					}
					externalVars = append(externalVars, inputExternalVars...)
				}
			}
			augmentPrintedFiles(call, wrappers)
			addExternalUses(externalVars)
			if readingsIncomplete {
				mutating = true
				addSegment(shallow, "")
				addUses(refs, false, -1)
			}
			// A value supplied to the statement counts only when
			// a converted command actually reads it through a
			// real request: segment those prefix and wrapper
			// assignments, and record every other variable the
			// statement expands (the ssh destination, an option
			// operand) as a skipped use, so an assignment feeding
			// only those drops its host.
			localNames := map[string]bool{}
			for _, a := range call.Assigns {
				if a.Name != nil {
					localNames[a.Name.Value] = true
					if otherVars[a.Name.Value] {
						idx := addSegment(renderAssignSegment(a), a.Name.Value)
						addUses(collectParamRefs(assignValueWords(a)...), false, idx)
					}
				}
			}
			seenWrapper := map[string]bool{}
			var supplied []callWord
			for _, r := range readings {
				for _, w := range r.wrappers {
					key := w.Value + "\x00" + strconv.FormatBool(w.AssignLike)
					if seenWrapper[key] {
						continue
					}
					seenWrapper[key] = true
					if w.AssignLike {
						if m := shellAssignNameRe.FindStringSubmatch(w.Value); m != nil {
							localNames[m[1]] = true
							if otherVars[m[1]] {
								supplied = append(supplied, w)
							}
						}
					}
				}
			}
			addWrapperWords(supplied, true)
			for name := range otherVars {
				uses = append(uses, shellVarUse{name: name, pos: pos, segment: -1, local: localNames[name]})
			}
			for name := range skippedVars {
				if !otherVars[name] {
					uses = append(uses, shellVarUse{name: name, pos: pos, skipped: true, segment: -1, local: localNames[name]})
				}
			}
			for _, name := range refs {
				if !otherVars[name] {
					addUses([]string{name}, true, -1)
				}
			}
			return true
		}
		// The first reading is classified below. When another one mutates, or
		// some were left out, the statement counts as a mutation of every host
		// it names. Every reading is classified, not just until the
		// first mutation: a secondary launcher reading can decode a
		// destination the statement text never names, and its hosts
		// have to reach the baseline check too.
		secondaryMutating := readingsIncomplete
		stmtShallow := renderStmtShallow(stmt)
		for _, r := range readings[1:] {
			hosts, mut := readingHTTPAction(r, stmtShallow, stmt, depth, budget)
			// Hosts are kept whether or not the reading mutates: a
			// read-only secondary reading decodes a destination the
			// statement text never names, and dropping it would
			// leave the completed read with no baseline to record.
			extraHosts = append(extraHosts, hosts...)
			if mut {
				secondaryMutating = true
			}
		}
		if secondaryMutating {
			mutating = true
			hasLiveHTTP = true
			addSegment(stmtShallow, "")
			addUses(refs, false, -1)
		}
		if len(call.Args) > 0 && strings.Contains(callWordOf(call.Args[0]).Value, "/") {
			// An external program reads the exported
			// environment, so an exported value is on its
			// way to another program even when the shell
			// only prints it.
			for _, ev := range exportedVars {
				if ev.offset < int(stmt.Pos().Offset()) {
					addUses([]string{ev.name}, false, -1)
				}
			}
		}

		if (prog == "echo" && !printFuncs["echo"]) || (prog == "printf" && !printFuncs["printf"] &&
			len(rest) > 0 && rest[0].Literal && !slices.ContainsFunc(rest, func(w callWord) bool {
			return w.Literal && strings.HasPrefix(w.Value, "-v")
		})) {
			// Printed text sends no request: it names no host,
			// records no baseline and requires none. printf -v
			// assigns instead of printing, so it stays a segment
			// for a later request that reads the variable. A
			// nested command substitution still walks below.
			// Printed output that a later pipeline stage sends
			// as a request is request text, not unused print:
			// its host is the host that stage mutates or reads.
			// Printed request text written to a file is
			// remembered under that file, with the variables
			// the print read: replacing on >, appending on >>,
			// and merging when the write may not run, so a
			// conditional overwrite keeps the possible earlier
			// contents. Only the file descriptor 1 finally
			// points at receives the print; earlier and
			// other-fd truncating redirects replace their
			// files with nothing the guard can read. The
			// record names no host yet:
			// only a later HTTP invocation consuming the file
			// on this filesystem charges its destination and
			// the variables that supplied it.
			// The printed contents are the command's
			// stdout, constructed from its format and
			// flags, not its joined arguments: printf
			// '%s\n' 'curl ...' prints the curl command
			// and echo -n prints no -n. Hosts are read
			// from that output, so an argument the
			// format never prints names no host, and a
			// host the format assembles from parts is
			// still found whole.
			dest, truncated := statementStdout(stmt)
			if dest.file == "" {
				// An earlier exec redirect sends this
				// print to its file instead of the pipe.
				for _, er := range execRedirs {
					if er.offset < int(stmt.Pos().Offset()) {
						dest = stdoutDest{file: er.file, append: true}
					}
				}
			}
			var printBudget *retainedTextBudget
			if dest.file != "" || dest.pipe {
				printBudget = printedFiles.budget()
			}
			printedOutput := printedStdout(prog, rest, printBudget)
			var fileHosts []string
			extractHostsFromText(printedOutput, func(h string) { fileHosts = append(fileHosts, h) })
			printVars := collectParamRefs(call.Args...)
			printedText := printedOutput
			// Descriptor 1 is resolved through every redirect
			// in order, duplication included: echo text
			// 3>req.cfg 1>&3 prints into req.cfg, and only
			// the file descriptor 1 finally points at
			// receives the print. Every other file a
			// truncating redirect opened was emptied before
			// the print ran. When descriptor 1 still points
			// at the pipe, the printed text is the upstream
			// contents for the next pipeline stage.
			conditional := stmtMayNotRun(stmt)
			if dest.file != "" || dest.pipe {
				// Retained printed text is bounded
				// like copied text; the hosts above
				// were read from the full output
				// before any cap.
				printedText = capRetainedText(printedFiles.budget(), printedText)
			}
			for _, file := range truncated {
				if file != dest.file {
					printedFiles.invalidate(file, conditional)
				}
			}
			if dest.file != "" {
				printedFiles.write(dest.file, fileHosts, nil, printVars, nil, nil, nil,
					dest.append && !slices.Contains(truncated, dest.file),
					conditional, printedText, "")
			}
			if dest.pipe {
				// Print arguments expand against the
				// shell state before this statement: a
				// prefix or wrapper assignment supplied
				// to the print itself (CFG=url printf
				// '%s' "$CFG") is not in effect for that
				// expansion, so it must not supply the
				// printed value. A preceding standalone
				// assignment still resolves through the
				// variable dependency recorded here.
				recordPipeStdout(stmt, pipeContents{
					hosts: append([]string(nil), fileHosts...),
					vars:  printVars,
					text:  printedText,
				})
			}
			// The same expansion order applies to a file
			// write: capture printed variables against the
			// preceding shell state only, not against this
			// statement's prefix or wrapper assignments.
			augmentPrintedFiles(nil, nil)
			if printedFeedsHTTP[stmt] && dest.file == "" {
				addSegment(shallow, "")
				addUses(refs, false, -1)
				return true
			}
			if scriptProg, ok := printedScriptFeeds[stmt]; ok && dest.pipe {
				// The printed text runs as script
				// source downstream, so it counts
				// only for the request it makes: a
				// piped curl -X POST charges its
				// host as a mutation, a bare URL or
				// print-only script charges nothing.
				scriptHosts, scriptMut, request := classifyScriptText(scriptProg,
					printedText, depth, shellClassifyContext{
						files: printedFiles.clone(), conditional: conditional,
						budget: budget,
					})
				if request {
					extraHosts = append(extraHosts, scriptHosts...)
					if scriptMut {
						mutating = true
					}
					addUses(refs, false, -1)
				} else {
					skippedNonHTTP = true
					addUses(refs, true, -1)
				}
				return true
			}
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}

		// Output redirects truncate their files before the
		// command runs, whatever the command is, so a later
		// consumer no longer reads the printed request that was
		// there. This runs before consumption below: a statement
		// that truncates the file it also names as input reads
		// the truncated file.
		applyRedirectWrites(stmt, prog, rest)
		if base := strings.ToLower(wrapperProgramBase(prog)); base == "cat" || base == "tee" {
			// A cat or tee stage hands its copied input to
			// the next pipeline stage when descriptor 1
			// still points at the pipe.
			if dest, _ := statementStdout(stmt); dest.pipe {
				if contents, ok := copyContents(stmt, base, rest); ok {
					recordPipeStdout(stmt, contents)
				}
			}
		}
		augmentPrintedFiles(call, wrappers)
		stdinHosts, stdinPossibleHosts, stdinVars, stdinPossibleVars,
			stdinExternalVars, stdinPossibleExternalVars, stdinText, stdinPossibleText := stmtStdin(stmt)
		consumeCtx := shellClassifyContext{
			files: printedFiles, stdinHosts: stdinHosts,
			stdinPossibleHosts: stdinPossibleHosts,
			stdinText:          stdinText, stdinPossibleText: stdinPossibleText,
			stdinVars: stdinVars, stdinPossibleVars: stdinPossibleVars,
			stdinExternalVars:         stdinExternalVars,
			stdinPossibleExternalVars: stdinPossibleExternalVars,
		}
		if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] {
			// The stdin on offer is the inherited one, so a
			// consumer here is what the caller is waiting to
			// hear about.
			consumeCtx.stdinConsumed = ctx.stdinConsumed
		}
		scriptStdinHandled := false
		if level := statementStdinConsumption(stmt); level != stdinNone {
			// A statement that consumes its stdin as
			// request arguments or request text (xargs
			// curl, a raw transport, an HTTP client stdin
			// option, shell data flow into a request)
			// charges the contents that stdin carries,
			// whether a pipeline stage copied them there,
			// a redirect named the printed file, or this
			// command inherited them: cat urls.txt |
			// xargs curl -X POST, xargs curl < urls.txt and
			// cat req.cfg | nc host port name their
			// destination only in those contents. A consumer
			// that never reads stdin (sh -c 'true' fed a
			// copied file, python3 -c 'pass', a client whose
			// destination is in its own arguments) charges
			// nothing, so it credits no baseline. Possible
			// contents count only when the consumer mutates.
			// A raw transport sends whatever request text
			// reaches it, so copied contents make it a
			// possible mutation of the host they name.
			//
			// Possible consumption (a shell or interpreter
			// reading its script from stdin, code that
			// reads stdin with no request in sight) is
			// weaker: reading script source sends no
			// request by itself, so its contents charge
			// only when the consumer mutates, never as
			// read-only baseline evidence. Script text the
			// statement itself carries, in a heredoc or
			// here-string, is classified as code instead:
			// the request it makes charges, a comment or
			// print-only script does not.
			consumerMutating := secondaryMutating ||
				commandMatchesMutatingHTTP(prog, rest, shallow, stmt, depth, budget)
			if rawHTTPTransportProgs[strings.ToLower(wrapperProgramBase(prog))] &&
				(len(stdinHosts) > 0 || len(stdinPossibleHosts) > 0 ||
					len(stdinVars) > 0 || len(stdinPossibleVars) > 0 ||
					len(stdinExternalVars) > 0 || len(stdinPossibleExternalVars) > 0) {
				consumerMutating = true
			}
			scriptText := stdinText
			heredocScript := false
			if level == stdinPossible {
				for _, redir := range stmt.Redirs {
					switch {
					case redir.Hdoc != nil:
						scriptText = renderWordShallow(redir.Hdoc)
						heredocScript = true
					case redir.Op == syntax.WordHdoc && redir.Word != nil:
						// The here-string contents
						// are the decoded word, as
						// stdinSourceFull records
						// them, not the quoted
						// spelling.
						scriptText = renderWordUnquotedShallow(redir.Word)
						heredocScript = true
					}
				}
			}
			if level == stdinPossible && scriptConsumerProg(stmt) != "" &&
				(scriptText != "" || stdinPossibleText != "" ||
					(printedFiles.textOverflow() &&
						(len(stdinHosts) > 0 || len(stdinPossibleHosts) > 0))) {
				scriptStdinHandled = heredocScript
				scriptHosts, scriptMut, request := classifyScriptText(prog,
					scriptText, depth, shellClassifyContext{
						files: printedFiles.clone(), conditional: stmtMayNotRun(stmt),
						budget: budget,
					})
				if request {
					extraHosts = append(extraHosts, scriptHosts...)
					addUses(stdinVars, false, -1)
					addExternalUses(stdinExternalVars)
					if scriptMut {
						mutating = true
					}
					if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] && ctx.stdinConsumed != nil {
						*ctx.stdinConsumed = true
					}
				}
				if stdinPossibleText != "" {
					// Possible script contents charge
					// only a mutation they may make,
					// never a read-only baseline.
					possibleHosts, possibleMut, possibleRequest := classifyScriptText(prog,
						stdinPossibleText, depth, shellClassifyContext{
							files: printedFiles.clone(), conditional: true,
							budget: budget,
						})
					if possibleRequest && possibleMut {
						extraHosts = append(extraHosts, possibleHosts...)
						addUses(stdinPossibleVars, false, -1)
						addExternalUses(stdinPossibleExternalVars)
						mutating = true
					}
				}
				if printedFiles.textOverflow() {
					// The script text was capped, so a
					// request past the cap is
					// uninspected: the hosts its full
					// contents named still charge,
					// and the incomplete verdict at
					// return keeps them from baseline
					// credit.
					extraHosts = append(extraHosts, stdinHosts...)
					extraHosts = append(extraHosts, stdinPossibleHosts...)
					addUses(stdinVars, false, -1)
					addUses(stdinPossibleVars, false, -1)
					addExternalUses(stdinExternalVars)
					addExternalUses(stdinPossibleExternalVars)
				}
			} else if level == stdinConfirmed || consumerMutating {
				if consumerMutating {
					mutating = true
				}
				if !stdinBodyOnlyWithDestination(prog, rest) {
					extraHosts = append(extraHosts, stdinHosts...)
					addUses(stdinVars, false, -1)
					addExternalUses(stdinExternalVars)
					if consumerMutating {
						extraHosts = append(extraHosts, stdinPossibleHosts...)
						addUses(stdinPossibleVars, false, -1)
						addExternalUses(stdinPossibleExternalVars)
					}
				}
				if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] && ctx.stdinConsumed != nil {
					*ctx.stdinConsumed = true
				}
			}
		}
		// A cd the guard can read moves where later relative
		// names resolve; a cd it cannot, or one that may not
		// run, leaves the directory unknown, so later names
		// match printed files by base name instead of exactly.
		if prog == "cd" || prog == "pushd" || prog == "popd" {
			dir := ""
			for _, w := range rest {
				if w.Literal && strings.HasPrefix(w.Value, "-") && w.Value != "-" {
					continue
				}
				dir = commandWordText(w)
				break
			}
			if prog == "popd" || dir == "" || dir == "-" || stmtConditional(stmt) {
				printedFiles.cwd = printedUnknownCwd
			} else if key, unresolved, uncertain := printedFiles.resolvePrintedPath(dir); unresolved || uncertain {
				printedFiles.cwd = printedUnknownCwd
			} else {
				printedFiles.cwd = key
			}
		}
		// A direct HTTP invocation consuming request text from
		// stdin or from a file an earlier print wrote: collect
		// that destination from the invocation's own options,
		// in this filesystem. Option-shaped text handed to a
		// program that sends no request (sh -c 'echo -K
		// req.cfg', whose payload classification below sees the
		// echo for what it is) charges nothing. The statement
		// segment below still carries the hosts the statement
		// itself names.
		for _, r := range readings {
			inputHosts, inputVars, inputExternalVars := consumeReadingInputs(consumeCtx, r.prog, r.rest,
				commandMatchesMutatingHTTP(r.prog, r.rest, shallow, stmt, depth, budget))
			extraHosts = append(extraHosts, inputHosts...)
			addUses(inputVars, false, -1)
			addExternalUses(inputExternalVars)
			for _, file := range outputFileNames(r.prog, r.rest) {
				printedFiles.outputOverwrite(file)
			}
		}
		if base := strings.ToLower(wrapperProgramBase(prog)); base == "find" || base == "parallel" {
			var children []execChild
			if base == "find" {
				children = findExecChildren(rest)
			} else {
				children = parallelChildren(rest)
			}
			for _, child := range children {
				childReadings, _ := unwrapReadings(child.words)
				for _, r := range childReadings {
					if r.text != "" {
						continue
					}
					childCtx := consumeCtx
					childCtx.files = readingFiles(r)
					inputHosts, inputVars, inputExternalVars := consumeReadingInputs(childCtx, r.prog, r.rest,
						readingMutatesHTTP(r, joinRemoteWords(child.words), nil, depth, budget))
					extraHosts = append(extraHosts, inputHosts...)
					addUses(inputVars, false, -1)
					addExternalUses(inputExternalVars)
					for _, file := range outputFileNames(r.prog, r.rest) {
						childCtx.files.outputOverwrite(file)
					}
				}
			}
		}

		// A find or parallel child whose every converted reading
		// is printed or otherwise excluded names no host: the
		// statement segment would put the printed destination
		// back, so the filtered verdict stands instead.
		execExcluded := false
		if base := strings.ToLower(wrapperProgramBase(prog)); base == "find" || base == "parallel" {
			var children []execChild
			if base == "find" {
				children = findExecChildren(rest)
			} else {
				children = parallelChildren(rest)
			}
			if len(children) > 0 {
				allExcluded := true
				for _, child := range children {
					childReadings, childIncomplete := unwrapReadings(child.words)
					if childIncomplete || len(childReadings) == 0 {
						allExcluded = false
						continue
					}
					for _, r := range childReadings {
						if r.text != "" {
							rHosts, rMut, rOther, _, rExternal := convertedReadingAction(r, depth, shellClassifyContext{
								files:                     readingFiles(r),
								stdinHosts:                stdinHosts,
								stdinPossibleHosts:        stdinPossibleHosts,
								stdinText:                 stdinText,
								stdinPossibleText:         stdinPossibleText,
								stdinVars:                 stdinVars,
								stdinPossibleVars:         stdinPossibleVars,
								stdinExternalVars:         stdinExternalVars,
								stdinPossibleExternalVars: stdinPossibleExternalVars,
								conditional:               stmtMayNotRun(stmt),
								budget:                    budget,
							})
							for name := range rOther {
								addUses([]string{name}, false, -1)
							}
							addExternalUses(rExternal)
							// The child was judged against this
							// statement's file state, so hosts it
							// resolved from a printed request
							// file exist nowhere in the statement
							// text and a later classification
							// with fresh file state cannot
							// recover them. Carry them, and its
							// mutation, into the result.
							extraHosts = append(extraHosts, rHosts...)
							if rMut {
								mutating = true
							}
							if len(rHosts) > 0 || rMut {
								allExcluded = false
							}
						} else if !r.commandText {
							allExcluded = false
						}
					}
				}
				if allExcluded {
					execExcluded = true
					skippedNonHTTP = true
				}
			}
		}
		augmentPrintedFiles(call, wrappers)

		if prog == "adb" {
			skippedNonHTTP = true
			httpClient := false
			if isShell, remote := adbShellRemoteWords(rest); isShell {
				subHosts, subMut, subClient := adbShellHTTPAction(remote, depth+1, budget)
				extraHosts = append(extraHosts, subHosts...)
				if subMut {
					mutating = true
				}
				httpClient = subClient
				if subClient {
					hasLiveHTTP = true
				}
			}
			// A deeplink variable feeds no HTTP request; a variable
			// handed to a real HTTP client inside adb shell does.
			addUses(refs, !httpClient, -1)
			return true
		}

		if isDirectAndroidCommand(prog, rest) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}

		if payload, payloadIdx, hasPayload := extractShellDashCParts(prog, rest); hasPayload {
			// A runner reading supplies this sh for its command
			// text, so the payload is part of this statement and
			// spends no nesting depth. A shell the source wrote
			// spends one level, as before.
			payloadDepth := depth + 1
			done := func() {}
			expand := true
			if readings[0].runnerShell {
				payloadDepth = depth
				done, expand = budget.enter()
				if !expand {
					// The runner nesting bound is reached,
					// so this payload stays unclassified.
					// Carry that as incomplete, separate
					// from a confirmed read: the text
					// check below may still prove a
					// mutation, but a miss, an HTTPie
					// body item for one, must not
					// authorize the payload as a read or
					// let its hosts record a baseline,
					// offline preview hosts included.
					incomplete = true
				}
			}
			var subHosts []string
			var subMut, subSkipped, subOK, subIncomplete, subLiveHTTP bool
			var subSkippedOnly, subOther map[string]bool
			var subExternal map[string]int
			// A nested local shell shares this filesystem: it
			// reads printed files written outside it, and its
			// own writes feed later local consumers. Its cwd
			// is its own, so a cd inside keys its writes
			// under that directory without moving this shell.
			subStdinConsumed := false
			if expand {
				subHosts, subMut, subSkipped, subOK, subIncomplete, subSkippedOnly, subOther, subExternal, subLiveHTTP = classifyShellCommandCtx(payload, payloadDepth, shellClassifyContext{
					files: printedFiles.clone(), stdinHosts: stdinHosts,
					stdinPossibleHosts: stdinPossibleHosts,
					stdinText:          stdinText, stdinPossibleText: stdinPossibleText,
					stdinVars: stdinVars, stdinPossibleVars: stdinPossibleVars,
					stdinExternalVars:         stdinExternalVars,
					stdinPossibleExternalVars: stdinPossibleExternalVars,
					conditional:               stmtMayNotRun(stmt), stdinConsumed: &subStdinConsumed,
					budget: budget,
				})
				done()
				if subStdinConsumed && ctx.stdinConsumed != nil {
					if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] {
						*ctx.stdinConsumed = true
					}
				}
				// A nonempty payload that could not be
				// classified at all, because it did not
				// parse or the nesting depth ran out, is
				// incomplete, not read-only: the text
				// check below misses an implicit HTTPie
				// body item, and a payload that resembles
				// echo was never confirmed as printed
				// text. An empty payload runs nothing and
				// keeps its verdict, as does one that
				// classified successfully.
				incomplete = incomplete || subIncomplete || (!subOK && strings.TrimSpace(payload) != "")
			}
			if !subOK && textMatchesMutatingHTTP(shellPayloadWithArgs(payload, rest[payloadIdx+1:])) {
				mutating = true
				hasLiveHTTP = true
			}
			if subOK {
				if subMut {
					mutating = true
				}
				if subLiveHTTP {
					hasLiveHTTP = true
				}
				extraHosts = append(extraHosts, subHosts...)
				if readings[0].runnerShell && !subSkipped {
					// A runner reading supplies this payload
					// as decoded text the statement may not
					// spell out (send-keys hexadecimal
					// bytes, an expanded run-shell
					// positional), so its destinations are
					// collected from the payload itself.
					// When the payload skips an invocation,
					// the filtered child list above is the
					// verdict and the raw text would put
					// the preview host back.
					extractHostsFromText(payload, func(h string) {
						extraHosts = append(extraHosts, h)
					})
				}
				// The words after the payload are the $0 name
				// and the positional arguments supplied to
				// the nested shell.
				positionalCount := len(rest) - payloadIdx - 2
				if positionalCount < 0 {
					positionalCount = 0
				}
				var assignSegIdx []int
				// Hosts the payload resolved from printed files
				// or stdin appear nowhere in the supplied words,
				// so they carry over whether or not the payload
				// also skipped a statement.
				extraHosts = append(extraHosts, subHosts...)
				if subSkipped {
					skippedNonHTTP = true
					// Trusting only the filtered child host
					// list would erase a real destination
					// supplied to this shell as a literal
					// positional argument or prefix
					// assignment: the child reads it as
					// $1 or $URL, so it never appears in
					// the child list. Segment every word
					// supplied to the shell instead, one
					// per positional parameter and prefix
					// assignment, so each is filtered by
					// how the payload reads it: a value
					// read only by the skipped preview
					// drops, a value feeding a real
					// request keeps its host.
					assignSegIdx = addPrefixAssignSegments(call)
					for j, w := range rest {
						if j == payloadIdx {
							continue
						}
						text := w.Value
						if !w.Literal && w.word != nil {
							text = renderWordShallow(w.word)
						}
						if j > payloadIdx {
							idx := addSegment(text, strconv.Itoa(j-payloadIdx-1))
							addUses(envParamRefs(w), false, idx)
							if w.word != nil {
								addUses(collectParamRefs(w.word), false, idx)
							}
						} else {
							addSegment(text, "")
							addUses(envParamRefs(w), false, -1)
							if w.word != nil {
								addUses(collectParamRefs(w.word), false, -1)
							}
						}
					}
					if subStdinConsumed {
						addHeredocSegments(stmt)
					}
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					addSegment(shallow, "")
				}
				localNames := addWrapperWords(wrappers, subSkipped)
				addPayloadUses(call, stmt, subSkippedOnly, subOther, subExternal, positionalCount, assignSegIdx, localNames)
				augmentPrintedFiles(call, wrappers)
				return true
			}
		}

		if payload, hasPayload := extractEvalPayload(prog, rest); hasPayload {
			// Eval runs in this shell, so its printed files and
			// its cd persist here exactly as written.
			subStdinConsumed := false
			subHosts, subMut, subSkipped, subOK, subIncomplete, subSkippedOnly, subOther, subExternal, subLiveHTTP := classifyShellCommandCtx(payload, depth+1, shellClassifyContext{
				files: printedFiles, stdinHosts: stdinHosts,
				stdinPossibleHosts: stdinPossibleHosts,
				stdinText:          stdinText, stdinPossibleText: stdinPossibleText,
				stdinVars: stdinVars, stdinPossibleVars: stdinPossibleVars,
				stdinExternalVars:         stdinExternalVars,
				stdinPossibleExternalVars: stdinPossibleExternalVars,
				conditional:               stmtMayNotRun(stmt), stdinConsumed: &subStdinConsumed,
				budget: budget,
			})
			incomplete = incomplete || subIncomplete || (!subOK && strings.TrimSpace(payload) != "")
			if subStdinConsumed && ctx.stdinConsumed != nil {
				if _, _, _, _, _, _, ownStdin := printedFiles.stdinSource(stmt); !ownStdin && !pipeFed[stmt] {
					*ctx.stdinConsumed = true
				}
			}
			if subOK {
				if subMut {
					mutating = true
				}
				if subLiveHTTP {
					hasLiveHTTP = true
				}
				extraHosts = append(extraHosts, subHosts...)
				var assignSegIdx []int
				extraHosts = append(extraHosts, subHosts...)
				if subSkipped {
					skippedNonHTTP = true
					// As with a nested shell, a prefix
					// assignment feeding a real request
					// in the payload keeps its host, and
					// one read only by the skipped
					// preview drops.
					assignSegIdx = addPrefixAssignSegments(call)
					if subStdinConsumed {
						addHeredocSegments(stmt)
					}
					// When the outer shell expanded variables into the eval
					// string before the child parsed it (e.g. eval "curl -d \"\$U\" '$U'"),
					// the inner parser sees literal '$U' and cannot tell an
					// outer expansion from its own skipped-only reads; always
					// keep outer arg refs live when the eval payload ran a
					// live HTTP client.
					if subLiveHTTP {
						for _, ref := range collectParamRefs(call.Args...) {
							addUses([]string{ref}, false, -1)
						}
					}
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					addSegment(shallow, "")
				}
				localNames := addWrapperWords(wrappers, subSkipped)
				addPayloadUses(call, stmt, subSkippedOnly, subOther, subExternal, -1, assignSegIdx, localNames)
				augmentPrintedFiles(call, wrappers)
				return true
			}
			if textMatchesMutatingHTTP(payload) {
				mutating = true
				hasLiveHTTP = true
			}
		}

		shallow = renderStmtShallow(stmt)
		// Flag checks read the selected reading when a wrapper, a
		// launcher or a command-text program supplied it: their
		// option values in the statement text are not the child's
		// flags. The statement text stays the host segment below,
		// and the override and raw-request checks still read it
		// whole for wrapper and launcher readings.
		mutationText := shallow
		if readings[0].text != "" {
			mutationText = readings[0].text
		}
		mutationRaw, mutationStmt := shallow, stmt
		if readings[0].commandText && readings[0].text != "" {
			// A converted reading is judged in its own
			// context: the statement around it is not its
			// syntax.
			mutationRaw, mutationStmt = mutationText, nil
		}
		if base := strings.ToLower(wrapperProgramBase(prog)); base == "find" || base == "parallel" {
			// The exec child may be a launcher whose decoded
			// destination the statement text never names
			// (send-keys hexadecimal bytes); collect it from
			// the child classification, on the same rendered
			// text commandMatchesMutatingHTTP reads. A
			// read-only child keeps its host too, so the
			// completed read can record its baseline. A child
			// invocation the classification deliberately
			// excluded, an offline preview through another
			// exec wrapper, makes the filtered list the
			// verdict: the statement segment below would put
			// its destination back.
			hosts, _, excluded := execWrapperHTTPAction(renderStmtSubst(stmt, substPlaceholder), budget)
			extraHosts = append(extraHosts, hosts...)
			if excluded {
				execExcluded = true
				skippedNonHTTP = true
			}
		}
		// A direct database connection sends no HTTP request, so like an adb
		// deeplink it is skipped for host collection: it needs no mutation
		// lease, and completing it does not record an HTTP GET baseline for
		// the database host. A mutating flag on the same invocation still
		// counts, so the skip only applies when nothing mutates. The
		// connection string may come from a variable assigned in the same
		// Bash call; that assignment is filtered by its uses below.
		if (strings.EqualFold(prog, "sqlmap") || strings.EqualFold(prog, "sqlmap.py")) &&
			sqlmapDirectMode(rest) &&
			!commandMatchesMutatingHTTPTexts(prog, rest, mutationText, mutationText, mutationRaw, mutationStmt, depth, budget) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}
		// A local-only HTTPie request (--offline, xh --curl or
		// --curl-long) builds the
		// request without sending it, so it is skipped the same way:
		// completing it is not evidence of an HTTP read and records no
		// baseline. An explicit mutating method keeps its result and
		// is not skipped.
		if httpieClientProgs[strings.ToLower(prog)] && httpieLocalOnly(strings.ToLower(prog), rest) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}
		if base := strings.ToLower(wrapperProgramBase(prog)); (base == "cat" || base == "tee") &&
			!printedFeedsHTTP[stmt] && !secondaryMutating {
			// Cat and tee copy text; they send no request.
			// What they copy reaches a host only through a
			// file record a later consumer reads, or through
			// a later pipeline stage that sends it, which
			// printedFeedsHTTP covers. Charging the copy
			// statement itself would credit a conditional
			// copy's variable host to a read-only consumer
			// of a file the copy may never have written, and
			// charge an unused copy at all.
			skippedNonHTTP = true
			addUses(refs, true, -1)
			// Variables the copied stdin expands are read
			// by the copy, not by a request: their hosts
			// travel through the file record, captured at
			// the write, so the assignment segment drops
			// here instead of charging at copy time.
			addUses(stdinVars, true, -1)
			addUses(stdinPossibleVars, true, -1)
			return true
		}
		if isAssignmentBuiltin(words) {
			addAssignmentSegments(call, words, stmt)
		} else if execExcluded {
			addUses(refs, true, -1)
		} else if scriptStdinHandled {
			// The heredoc script was classified as code
			// above; its text must not also charge as a
			// destination segment, or a comment naming a
			// URL would credit a baseline again.
			var parts []string
			for _, a := range call.Args {
				parts = append(parts, renderWordShallow(a))
			}
			addSegment(strings.Join(parts, " "), "")
			addUses(refs, false, -1)
		} else if !secondaryMutating && !readingsIncomplete && len(readings) == 1 {
			if keptWords, strippedWords, stdinDataOnly, filtered := filterHTTPClientHostWords(prog, rest); filtered {
				skippedNonHTTP = true
				hasLiveHTTP = true
				for _, a := range call.Assigns {
					addSegment(renderAssignSegment(a), "")
					addUses(collectParamRefs(assignValueWords(a)...), false, -1)
				}
				for _, w := range wrappers {
					if text := renderCallWordHostText(w); text != "" {
						addSegment(text, "")
					}
					addUses(envParamRefs(w), false, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), false, -1)
					}
				}
				keptParts := make([]string, 0, len(keptWords)+1)
				if prog != "" {
					keptParts = append(keptParts, prog)
				}
				for _, w := range keptWords {
					if text := renderCallWordHostText(w); text != "" {
						keptParts = append(keptParts, text)
					}
					addUses(envParamRefs(w), false, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), false, -1)
					}
				}
				if len(keptParts) > 0 {
					addSegment(strings.Join(keptParts, " "), "")
				}
				for _, w := range strippedWords {
					addUses(envParamRefs(w), true, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), true, -1)
					}
				}
				if stmt != nil {
					for _, r := range stmt.Redirs {
						w := redirInlineWord(r)
						if w == nil {
							continue
						}
						if stdinDataOnly {
							addUses(collectParamRefs(w), true, -1)
						} else {
							addSegment(renderWordShallow(w), "")
							addUses(collectParamRefs(w), false, -1)
						}
					}
				}
			} else {
				if p := strings.ToLower(strings.TrimSpace(prog)); httpClientProgs[p] || isScriptInterpreter(p) {
					hasLiveHTTP = true
				}
				addSegment(shallow, "")
				// A value that is only shown reaches no host.
				addUses(refs, prints[stmt], -1)
			}
		} else {
			if p := strings.ToLower(strings.TrimSpace(prog)); httpClientProgs[p] || isScriptInterpreter(p) {
				hasLiveHTTP = true
			}
			addSegment(shallow, "")
			addUses(refs, false, -1)
		}
		if commandMatchesMutatingHTTPTexts(prog, rest, mutationText, mutationText, mutationRaw, mutationStmt, depth, budget) {
			mutating = true
			hasLiveHTTP = true
		}
		return true
	})

	dropped := droppedHostSegments(segments, uses)
	skippedOnlyVars, otherUseVars, externalUseVars = shellUseSummary(segments, uses, dropped, depth)

	// Collect hosts only from non-skipped parts of the AST and any inner
	// HTTP invocations inside adb shell, sh -c, a launcher reading or a
	// converted ssh, gdb or make reading. Assignment segments whose
	// value feeds only a skipped invocation are dropped one by one, so
	// an HTTP assignment sharing the statement, the variable name, or
	// the loop variable keeps its host. This list is authoritative:
	// rescanning the rendered command would also name hosts outside
	// the statements read here.
	seen := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, h := range extraHosts {
		addHost(h)
	}
	for i, seg := range segments {
		if dropped[i] {
			continue
		}
		extractHostsFromText(seg.text, addHost)
	}
	// Retained script text that overflowed its budget was not
	// fully inspected, so the classification is incomplete: its
	// hosts still charge, and completing it records no baseline.
	incomplete = incomplete || printedFiles.textOverflow()
	return hosts, mutating, skippedNonHTTP, true, incomplete, skippedOnlyVars, otherUseVars, externalUseVars, hasLiveHTTP
}

// curlExtraBoolLongFlags covers common no-argument curl long options not listed
// in target_command.go's curlOptions.longFlags, so stateful-guard payload host
// filtering does not fall back to raw scanning when they appear alongside -d/-H.
var curlExtraBoolLongFlags = nameSet(
	"next location-trusted post301 post302 post303 anyauth basic digest ntlm " +
		"negotiate proxytunnel http0.9 ignore-content-length suppress-connect-headers " +
		"disallow-username-in-url no-npn tcp-fastopen no-clobber",
)

func stripExpandPrefix(name string) string {
	for {
		next, ok := strings.CutPrefix(name, "expand-")
		if !ok {
			return name
		}
		name = next
	}
}

func renderCallWordHostText(w callWord) string {
	if !w.Literal && w.word != nil {
		return renderWordShallow(w.word)
	}
	return w.Value
}

// wordIsSingleShellArg reports whether w is guaranteed to produce exactly one
// runtime argv element (no IFS word splitting, no unquoted glob/brace
// expansion, and no multi-word array/positional expansion like "$@" or
// "${arr[@]}"). Used by filterHTTPClientHostWords so any word that could shift
// argument boundaries at runtime fails closed to the full host scan.
func wordIsSingleShellArg(w callWord) bool {
	if w.word == nil {
		return w.Literal && !w.envExpands
	}
	for _, part := range w.word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[{") {
				return false
			}
		case *syntax.SglQuoted:
			// Single quotes prevent splitting, globbing, and expansion.
		case *syntax.DblQuoted:
			multi := false
			syntax.Walk(p, func(n syntax.Node) bool {
				if multi {
					return false
				}
				// Command substitutions run in their own subshell and produce one
				// quoted argument string in the outer word, so do not descend into
				// their internal parameter expansions (syntax.Walk of the outer
				// file still inspects them as statements).
				if _, isCmd := n.(*syntax.CmdSubst); isCmd {
					return false
				}
				param, ok := n.(*syntax.ParamExp)
				if !ok {
					return true
				}
				if (param.Param != nil && param.Param.Value == "@") ||
					param.Names == syntax.NamesPrefixWords ||
					(param.Index != nil && arithmIsAtSubscript(param.Index)) {
					multi = true
					return false
				}
				return true
			})
			if multi {
				return false
			}
		default:
			// Unquoted parameter expansion, command/process substitution,
			// arithmetic expansion, brace expansion, or extglob can split
			// into zero or multiple runtime arguments.
			return false
		}
	}
	return true
}

func arithmIsAtSubscript(expr syntax.ArithmExpr) bool {
	w, ok := expr.(*syntax.Word)
	if !ok || len(w.Parts) != 1 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && lit.Value == "@"
}

// filterHTTPClientHostWords splits the argument list of a curl, curlie, wget,
// or wget2 invocation into kept destination/option words and stripped request
// body/header value words for stateful-guard host extraction. Only options
// whose values are sent inside the HTTP request payload or headers (never TCP
// destinations) are stripped; URLs, proxies, resolve/connect-to overrides, and
// config files are always kept. Any unknown option, ambiguous non-literal
// option name, word that can split or shift runtime argument boundaries, or
// missing required value fails closed and returns changed=false.
//
// This affects only StatefulTargetGuard baseline/lease host extraction; the
// target gate reads the same split under its own rules (readSentValues).
func filterHTTPClientHostWords(prog string, rest []callWord) (kept, stripped []callWord, stdinDataOnly, changed bool) {
	kept, stripped, stdinDataOnly, ok := splitHTTPClientWords(prog, rest, false)
	if !ok || len(stripped) == 0 {
		return rest, nil, false, false
	}
	return kept, stripped, stdinDataOnly, true
}

// stdinBodyOnlyWithDestination reports whether an HTTP client reads
// its stdin only as request body data while its destination is
// already in its arguments: a host named in that body is sent as
// data, not connected to, so it charges no baseline. With no
// destination in the arguments the contents are the only place a
// destination can come from and still charge.
func stdinBodyOnlyWithDestination(prog string, rest []callWord) bool {
	kept, _, stdinDataOnly, ok := splitHTTPClientWords(prog, rest, false)
	if !ok || !stdinDataOnly {
		return false
	}
	for _, w := range kept {
		if w.option == "" && !strings.HasPrefix(w.Value, "-") {
			return true
		}
	}
	return false
}

// splitHTTPClientWords is the option walk of filterHTTPClientHostWords. ok is
// false when a word could not be read. A word that holds the value of an option
// names that option as it is written, one letter for a short one. Only with
// requestTarget is --request-target an option it knows.
func splitHTTPClientWords(prog string, rest []callWord, requestTarget bool) (kept, stripped []callWord, stdinDataOnly, ok bool) {
	p := strings.ToLower(strings.TrimSpace(prog))
	isCurl := false
	switch p {
	case "curl", "curl.exe", "curlie", "curlie.exe":
		isCurl = true
	case "wget", "wget.exe", "wget2", "wget2.exe":
		isCurl = false
	default:
		return rest, nil, false, false
	}

	isStrippedDataLong := func(name string) bool {
		if isCurl {
			return curlOptions.longData[stripExpandPrefix(name)]
		}
		return wgetOptions.longData[name]
	}
	isStrippedLong := func(name string) bool {
		if isStrippedDataLong(name) {
			return true
		}
		base := name
		if isCurl {
			base = stripExpandPrefix(name)
		}
		switch base {
		case "header", "referer", "user-agent":
			return true
		case "cookie":
			return isCurl
		}
		return false
	}
	isNonStrippedValueLong := func(name string) bool {
		if isStrippedLong(name) {
			return false
		}
		if isCurl {
			base := stripExpandPrefix(name)
			return curlOptions.longArgs[base] || base == "variable" || base == "config" || requestTarget && base == "request-target"
		}
		return wgetOptions.longArgs[name] || name == "config"
	}
	isBoolLong := func(name string) bool {
		if isCurl {
			if curlOptions.longFlags[name] || curlExtraBoolLongFlags[name] {
				return true
			}
			if base, ok := strings.CutPrefix(name, "no-"); ok {
				return curlOptions.longFlags[base] || curlExtraBoolLongFlags[base]
			}
			return false
		}
		return wgetOptions.longFlags[name]
	}
	isStrippedDataShort := func(c byte) bool {
		return isCurl && curlOptions.shortData[c]
	}
	isStrippedShort := func(c byte) bool {
		if isCurl {
			return curlOptions.shortData[c] || c == 'H' || c == 'e' || c == 'A' || c == 'b'
		}
		return c == 'U'
	}
	isNonStrippedValueShort := func(c byte) bool {
		if isStrippedShort(c) {
			return false
		}
		if isCurl {
			return curlOptions.shortArgs[c]
		}
		return wgetOptions.shortArgs[c]
	}
	isBoolShort := func(c byte) bool {
		if isCurl {
			return curlOptions.shortFlags[c] || c == ':'
		}
		return wgetOptions.shortFlags[c]
	}
	// checkNonBodyStdin marks sawNonBodyStdin when a non-body option may read
	// stdin (config files, curl --variable ...@-, or any non-output option with
	// "-" / "@-" or a non-literal value that could resolve to stdin).
	isOutputOnlyLong := func(name string) bool {
		base := name
		if isCurl {
			base = stripExpandPrefix(name)
		}
		switch base {
		case "output", "dump-header", "cookie-jar", "output-document", "output-file", "append-output", "save-cookies":
			return true
		}
		return false
	}
	isOutputOnlyShort := func(c byte) bool {
		if isCurl {
			return c == 'o' || c == 'D' || c == 'c'
		}
		return c == 'o' || c == 'O' || c == 'a'
	}
	valueReadsStdin := func(v string, literal bool) bool {
		if !literal {
			return true
		}
		return v == "-" || strings.Contains(v, "@-")
	}

	kept = make([]callWord, 0, len(rest))
	keep := func(w callWord, option string) {
		w.option = option
		kept = append(kept, w)
	}
	strip := func(w callWord, option string) {
		w.option = option
		stripped = append(stripped, w)
	}
	endOfOptions := false
	sawStdinData := false
	sawNonBodyStdin := false
	// sawAmbiguousOptWord becomes true if a non-literal argument with no fixed
	// non-dash prefix (e.g. "$OPT") appears while options are still parsed.
	// Such a word could expand to an option that consumes the next argument
	// (-d, -o, -K) and shifts later option boundaries, so any stripped option
	// after it fails closed and stdin is not treated as body-only.
	sawAmbiguousOptWord := false

	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !wordIsSingleShellArg(w) {
			return rest, nil, false, false
		}
		if endOfOptions {
			kept = append(kept, w)
			continue
		}
		if !w.Literal {
			tok := wordPrefix(w)
			if w.envExpands {
				tok, _, _ = strings.Cut(tok, "${")
			}
			if strings.HasPrefix(tok, "--") {
				name, _, hasEq := strings.Cut(tok[2:], "=")
				if !hasEq {
					return rest, nil, false, false
				}
				if isStrippedLong(name) {
					if sawAmbiguousOptWord {
						return rest, nil, false, false
					}
					strip(w, name)
					continue
				}
				if isNonStrippedValueLong(name) {
					base := name
					if isCurl {
						base = stripExpandPrefix(name)
					}
					if base == "config" || base == "variable" || !isOutputOnlyLong(name) {
						sawNonBodyStdin = true
					}
					keep(w, name)
					continue
				}
				return rest, nil, false, false
			}
			if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
				handled := false
				for j := 1; j < len(tok); j++ {
					c := tok[j]
					switch {
					case isStrippedShort(c):
						if sawAmbiguousOptWord {
							return rest, nil, false, false
						}
						// If an expansion immediately follows the option letter and
						// can expand to empty with more words following, the client
						// consumes the next word as its value and shifts all
						// subsequent option boundaries; fail closed.
						if j == len(tok)-1 && attachedExpansionMayBeEmpty(w) && i+1 < len(rest) {
							return rest, nil, false, false
						}
						strip(w, string(c))
						handled = true
					case isNonStrippedValueShort(c):
						if !isOutputOnlyShort(c) {
							sawNonBodyStdin = true
						}
						if j == len(tok)-1 && attachedExpansionMayBeEmpty(w) {
							return rest, nil, false, false
						}
						keep(w, string(c))
						handled = true
					case isBoolShort(c):
						if j == len(tok)-1 {
							return rest, nil, false, false
						}
					default:
						return rest, nil, false, false
					}
					if handled {
						break
					}
				}
				if !handled {
					return rest, nil, false, false
				}
				continue
			}
			if tok == "" || strings.HasPrefix(tok, "-") {
				// No fixed non-dash prefix (empty or bare "-" before an expansion
				// like "-$OPT"): runtime value could be an option such as -d, -o, or -K.
				sawAmbiguousOptWord = true
				sawNonBodyStdin = true
			}
			kept = append(kept, w)
			continue
		}

		tok := w.Value
		if tok == "--" {
			kept = append(kept, w)
			endOfOptions = true
			continue
		}
		if tok == "-" || !strings.HasPrefix(tok, "-") {
			kept = append(kept, w)
			continue
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasEq := strings.Cut(tok[2:], "=")
			switch {
			case isStrippedLong(name):
				if sawAmbiguousOptWord {
					return rest, nil, false, false
				}
				if hasEq {
					if isCurl && isStrippedDataLong(name) && val == "@-" {
						sawStdinData = true
					}
					strip(w, name)
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if isCurl && isStrippedDataLong(name) && rest[i+1].Literal && rest[i+1].Value == "@-" {
						sawStdinData = true
					}
					kept = append(kept, w)
					strip(rest[i+1], name)
					i++
				}
			case isNonStrippedValueLong(name):
				base := name
				if isCurl {
					base = stripExpandPrefix(name)
				}
				keep(w, name)
				if hasEq {
					if base == "config" || base == "variable" || (!isOutputOnlyLong(name) && valueReadsStdin(val, true)) {
						sawNonBodyStdin = true
					}
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if base == "config" || base == "variable" || (!isOutputOnlyLong(name) && valueReadsStdin(rest[i+1].Value, rest[i+1].Literal)) {
						sawNonBodyStdin = true
					}
					keep(rest[i+1], name)
					i++
				}
			case isBoolLong(name):
				if hasEq {
					return rest, nil, false, false
				}
				kept = append(kept, w)
			default:
				return rest, nil, false, false
			}
			continue
		}

		// Short option cluster.
		clusterDone := false
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			switch {
			case isStrippedShort(c):
				if sawAmbiguousOptWord {
					return rest, nil, false, false
				}
				if j < len(tok)-1 {
					if isStrippedDataShort(c) && tok[j+1:] == "@-" {
						sawStdinData = true
					}
					strip(w, string(c))
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if isStrippedDataShort(c) && rest[i+1].Literal && rest[i+1].Value == "@-" {
						sawStdinData = true
					}
					kept = append(kept, w)
					strip(rest[i+1], string(c))
					i++
				}
				clusterDone = true
			case isNonStrippedValueShort(c):
				keep(w, string(c))
				if j < len(tok)-1 {
					if (isCurl && c == 'K') || (!isOutputOnlyShort(c) && valueReadsStdin(tok[j+1:], true)) {
						sawNonBodyStdin = true
					}
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if (isCurl && c == 'K') || (!isOutputOnlyShort(c) && valueReadsStdin(rest[i+1].Value, rest[i+1].Literal)) {
						sawNonBodyStdin = true
					}
					keep(rest[i+1], string(c))
					i++
				}
				clusterDone = true
			case isBoolShort(c):
				// continue cluster
			default:
				return rest, nil, false, false
			}
			if clusterDone {
				break
			}
		}
		if !clusterDone {
			kept = append(kept, w)
		}
	}
	return kept, stripped, sawStdinData && !sawNonBodyStdin, true
}

// statefulAction is the host classification of one HTTP-ish tool call. A
// mutating request only requires a baseline and mutation lease on the host it
// actually mutates; read-only requests in the same race are not charged.
// incomplete is a classification that could not confirm a read, because
// it ran out of runner nesting bound or a nested payload did not parse
// or ran out of shell nesting depth: its hosts need a baseline and a
// lease like a possible mutation, and completing it records no baseline.
type statefulAction struct {
	hosts         []string
	mutationHosts []string
	mutating      bool
	incomplete    bool
}

func (a *statefulAction) addHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	for _, existing := range a.hosts {
		if existing == h {
			return
		}
	}
	a.hosts = append(a.hosts, h)
}

func (a *statefulAction) addMutationHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	a.mutating = true
	for _, existing := range a.mutationHosts {
		if existing == h {
			return
		}
	}
	a.mutationHosts = append(a.mutationHosts, h)
}

type wireHeaderShape struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireRequestShape struct {
	Method                string            `json:"method"`
	URL                   string            `json:"url"`
	RawWire               string            `json:"raw_wire"`
	Headers               []wireHeaderShape `json:"headers"`
	Body                  string            `json:"body"`
	TLSServerName         string            `json:"tls_server_name"`
	TimeoutMS             int               `json:"timeout_ms"`
	AllowAmbiguousFraming *bool             `json:"allow_ambiguous_framing"`
	Requests              json.RawMessage   `json:"requests"`
	DesyncProbe           json.RawMessage   `json:"desync_probe"`
	WAFDifferential       json.RawMessage   `json:"waf_differential"`
}

// wireRawRequestLineRe finds request-line shaped runs anywhere in raw bytes,
// including a method hidden after another HTTP/1.1 token on the same line.
var wireRawRequestLineRe = regexp.MustCompile(`(?i)(?:^|[[:space:]])([^[:space:]]+)[[:space:]]+[^[:space:]]+[[:space:]]+HTTP/[0-9]+\.[0-9]+`)

// isReadOnlyWireHeaderName reports whether name is a strict HTTP token,
// rejecting obfuscated header names that rely on AllowAmbiguousFraming.
func isReadOnlyWireHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return false
		}
	}
	return true
}

// isReadOnlyWAFShape reports whether a waf_differential calibration request is
// strictly read-only so CompileWAFDifferential can only compile read-only
// variants with no body and no framing headers.
func isReadOnlyWAFShape(r wireRequestShape) bool {
	if r.RawWire != "" || r.Body != "" {
		return false
	}
	upper := strings.ToUpper(strings.TrimSpace(r.Method))
	if upper != "" && !isReadOnlyHTTPMethod(upper) {
		return false
	}
	if !structuredWireBoundaryVerified(r) {
		return false
	}
	for _, h := range r.Headers {
		if !isReadOnlyWireHeaderName(h.Name) || strings.ContainsAny(h.Value, "\r\n\x00") {
			return false
		}
		switch strings.ToLower(h.Name) {
		case "content-length", "transfer-encoding":
			return false
		case "x-http-method-override", "x-method-override", "x-http-method":
			if !isReadOnlyHTTPMethod(h.Value) {
				return false
			}
		}
	}
	return true
}

// structuredWireBoundaryVerified reports whether a structured RawHTTP/RaceHTTP
// request is safely read-only: no body and no framing header that can hide or
// smuggle additional request bytes.
func structuredWireBoundaryVerified(r wireRequestShape) bool {
	if r.Body != "" {
		return false
	}
	contentLengths := 0
	for _, h := range r.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch name {
		case "transfer-encoding":
			return false
		case "content-length":
			contentLengths++
			if contentLengths > 1 {
				return false
			}
			n, err := strconv.ParseUint(strings.TrimSpace(h.Value), 10, 63)
			if err != nil || n != 0 {
				return false
			}
		}
	}
	return true
}

// rawWireBoundaryVerified reports whether raw contains one request whose header
// block and body framing have an unambiguous boundary. Any Transfer-Encoding,
// duplicate/invalid Content-Length, missing header terminator, or trailing bytes
// after the declared body is treated as ambiguous.
func rawWireBoundaryVerified(raw string) bool {
	head := ""
	body := ""
	best := -1
	sepLen := 0
	for _, sep := range []string{"\r\n\r\n", "\n\n", "\r\r"} {
		if i := strings.Index(raw, sep); i >= 0 && (best < 0 || i < best) {
			best = i
			sepLen = len(sep)
		}
	}
	if best < 0 {
		return false
	}
	head = raw[:best]
	body = raw[best+sepLen:]
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return false
	}
	first := strings.Fields(lines[0])
	if len(first) < 3 || !strings.HasPrefix(strings.ToUpper(first[2]), "HTTP/") {
		return false
	}
	var contentLengths []uint64
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return false
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		value := strings.TrimSpace(line[colon+1:])
		switch name {
		case "transfer-encoding":
			return false
		case "content-length":
			n, err := strconv.ParseUint(value, 10, 63)
			if err != nil {
				return false
			}
			contentLengths = append(contentLengths, n)
		}
	}
	if len(contentLengths) > 1 {
		return false
	}
	if len(contentLengths) == 0 {
		return len(body) == 0
	}
	return uint64(len(body)) == contentLengths[0]
}

// inspectRawWire extracts every HTTP request-line method found in raw_wire
// bytes and whether the request boundary could be verified. A smuggled request
// hidden inside a body or ambiguous framing must never be classified read-only.
func inspectRawWire(raw string) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, true
	}
	var methods []string
	seen := map[string]bool{}
	addMethod := func(m string) {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" && !seen[m] {
			seen[m] = true
			methods = append(methods, m)
		}
	}
	// Always classify the actual first request line, including custom method
	// tokens that the broader scanner below cannot spell.
	line := raw
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		line = raw[:i]
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		addMethod(fields[0])
	}
	for _, match := range wireRawRequestLineRe.FindAllStringSubmatch(raw, -1) {
		if len(match) >= 2 {
			addMethod(match[1])
		}
	}
	return methods, rawWireBoundaryVerified(raw)
}

func classifyWireHTTPAction(toolName string, input json.RawMessage) (statefulAction, error) {
	var action statefulAction
	if len(input) == 0 {
		return action, fmt.Errorf("%s input is missing", toolName)
	}
	addRequest := func(method, rawURL string) error {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return fmt.Errorf("%s request URL is missing", toolName)
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return fmt.Errorf("%s request has an invalid URL: %w", toolName, err)
		}
		if u.User != nil {
			return fmt.Errorf("%s request URL must not carry user info", toolName)
		}
		if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
			return fmt.Errorf("%s request URL must use http or https", toolName)
		}
		t, ok := NormalizeTarget(rawURL)
		if !ok || t.Host == "" {
			return fmt.Errorf("%s request has an unreadable target host %q", toolName, rawURL)
		}
		action.addHost(t.Host)
		switch method {
		case "GET", "HEAD", "OPTIONS":
		default:
			action.addMutationHost(t.Host)
		}
		return nil
	}
	addShape := func(r wireRequestShape) error {
		if methods, verified := inspectRawWire(r.RawWire); len(methods) > 0 {
			for _, method := range methods {
				if err := addRequest(method, r.URL); err != nil {
					return err
				}
			}
			if !verified {
				// Ambiguous framing or a boundary we cannot verify must require
				// the mutation baseline and lease without rewriting the bytes.
				if err := addRequest("AMBIGUOUS", r.URL); err != nil {
					return err
				}
			}
			return nil
		}
		method := strings.TrimSpace(r.Method)
		if method == "" && strings.TrimSpace(r.RawWire) != "" {
			return fmt.Errorf("%s raw_wire has no readable request method", toolName)
		}
		if err := addRequest(method, r.URL); err != nil {
			return err
		}
		upper := strings.ToUpper(strings.TrimSpace(method))
		if upper == "" || upper == "GET" || upper == "HEAD" || upper == "OPTIONS" {
			if !structuredWireBoundaryVerified(r) {
				// Structured headers/body carry the same smuggling surface as
				// raw_wire bytes; ambiguous shapes require a mutation lease.
				if err := addRequest("AMBIGUOUS", r.URL); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if toolName == "RawHTTP" {
		var raw struct {
			Method                string            `json:"method"`
			URL                   string            `json:"url"`
			RawWire               string            `json:"raw_wire"`
			Headers               []wireHeaderShape `json:"headers"`
			Body                  string            `json:"body"`
			TLSServerName         string            `json:"tls_server_name"`
			TimeoutMS             int               `json:"timeout_ms"`
			AllowAmbiguousFraming *bool             `json:"allow_ambiguous_framing"`
			Requests              json.RawMessage   `json:"requests"`
			DesyncProbe           json.RawMessage   `json:"desync_probe"`
			WAFDifferential       json.RawMessage   `json:"waf_differential"`
		}
		if err := json.Unmarshal(input, &raw); err != nil {
			return action, fmt.Errorf("invalid RawHTTP input: %w", err)
		}
		hasRequestFields := func(r wireRequestShape) bool {
			if strings.TrimSpace(r.URL) != "" || strings.TrimSpace(r.RawWire) != "" ||
				r.Body != "" || len(r.Headers) > 0 || strings.TrimSpace(r.TLSServerName) != "" {
				return true
			}
			m := strings.ToUpper(strings.TrimSpace(r.Method))
			return m != "" && m != "GET"
		}
		isPlaceholderItem := func(r wireRequestShape) bool {
			return !hasRequestFields(r) && (r.TimeoutMS <= 0 || r.TimeoutMS == 5000)
		}
		var hasNestedModes func(wireRequestShape) bool
		hasNestedModes = func(r wireRequestShape) bool {
			if len(r.Requests) > 0 && strings.TrimSpace(string(r.Requests)) != "null" {
				var nestedReqs []wireRequestShape
				if err := json.Unmarshal(r.Requests, &nestedReqs); err == nil {
					for _, nr := range nestedReqs {
						if !isPlaceholderItem(nr) || hasNestedModes(nr) {
							return true
						}
					}
				}
			}
			if len(r.DesyncProbe) > 0 && strings.TrimSpace(string(r.DesyncProbe)) != "null" {
				var ndp struct {
					Carrier      wireRequestShape  `json:"carrier"`
					Smuggled     *wireRequestShape `json:"smuggled"`
					Follower     *wireRequestShape `json:"follower"`
					SmuggledHost string            `json:"smuggled_host"`
					Variants     []string          `json:"variants"`
				}
				if err := json.Unmarshal(r.DesyncProbe, &ndp); err != nil ||
					!(isPlaceholderItem(ndp.Carrier) && !hasNestedModes(ndp.Carrier) &&
						(ndp.Smuggled == nil || (isPlaceholderItem(*ndp.Smuggled) && !hasNestedModes(*ndp.Smuggled))) &&
						(ndp.Follower == nil || (isPlaceholderItem(*ndp.Follower) && !hasNestedModes(*ndp.Follower))) &&
						strings.TrimSpace(ndp.SmuggledHost) == "" && len(ndp.Variants) == 0) {
					return true
				}
			}
			if len(r.WAFDifferential) > 0 && strings.TrimSpace(string(r.WAFDifferential)) != "null" {
				var nwd struct {
					BenignBaseline *wireRequestShape `json:"benign_baseline"`
					BlockedProbe   *wireRequestShape `json:"blocked_probe"`
					Variants       []string          `json:"variants"`
				}
				if err := json.Unmarshal(r.WAFDifferential, &nwd); err != nil ||
					!((nwd.BenignBaseline == nil || (isPlaceholderItem(*nwd.BenignBaseline) && !hasNestedModes(*nwd.BenignBaseline))) &&
						(nwd.BlockedProbe == nil || (isPlaceholderItem(*nwd.BlockedProbe) && !hasNestedModes(*nwd.BlockedProbe))) &&
						len(nwd.Variants) == 0) {
					return true
				}
			}
			return false
		}
		topLevel := wireRequestShape{
			Method:                raw.Method,
			URL:                   raw.URL,
			RawWire:               raw.RawWire,
			Headers:               raw.Headers,
			Body:                  raw.Body,
			TLSServerName:         raw.TLSServerName,
			TimeoutMS:             raw.TimeoutMS,
			AllowAmbiguousFraming: raw.AllowAmbiguousFraming,
		}
		hasTopLevel := hasRequestFields(topLevel)
		var reqList []wireRequestShape
		hasRequests := false
		if len(raw.Requests) > 0 && string(raw.Requests) != "null" {
			if err := json.Unmarshal(raw.Requests, &reqList); err == nil {
				for _, r := range reqList {
					if !isPlaceholderItem(r) || hasNestedModes(r) {
						hasRequests = true
						break
					}
				}
			}
		}
		var wd struct {
			BenignBaseline *wireRequestShape `json:"benign_baseline"`
			BlockedProbe   *wireRequestShape `json:"blocked_probe"`
			Variants       []string          `json:"variants"`
		}
		hasWAF := false
		if len(raw.WAFDifferential) > 0 && string(raw.WAFDifferential) != "null" {
			if err := json.Unmarshal(raw.WAFDifferential, &wd); err != nil {
				return action, fmt.Errorf("invalid RawHTTP waf_differential: %w", err)
			}
			wdPlaceholder := (wd.BenignBaseline == nil || (isPlaceholderItem(*wd.BenignBaseline) && !hasNestedModes(*wd.BenignBaseline))) &&
				(wd.BlockedProbe == nil || (isPlaceholderItem(*wd.BlockedProbe) && !hasNestedModes(*wd.BlockedProbe))) &&
				len(wd.Variants) == 0
			hasWAF = !wdPlaceholder
		}
		if len(raw.DesyncProbe) > 0 && string(raw.DesyncProbe) != "null" {
			var dp struct {
				Carrier      wireRequestShape  `json:"carrier"`
				Smuggled     *wireRequestShape `json:"smuggled"`
				Follower     *wireRequestShape `json:"follower"`
				SmuggledHost string            `json:"smuggled_host"`
				Variants     []string          `json:"variants"`
			}
			if err := json.Unmarshal(raw.DesyncProbe, &dp); err != nil {
				return action, fmt.Errorf("invalid RawHTTP desync_probe: %w", err)
			}
			dpPlaceholder := isPlaceholderItem(dp.Carrier) && !hasNestedModes(dp.Carrier) &&
				(dp.Smuggled == nil || (isPlaceholderItem(*dp.Smuggled) && !hasNestedModes(*dp.Smuggled))) &&
				(dp.Follower == nil || (isPlaceholderItem(*dp.Follower) && !hasNestedModes(*dp.Follower))) &&
				strings.TrimSpace(dp.SmuggledHost) == "" &&
				len(dp.Variants) == 0
			if !dpPlaceholder {
				if hasRequests || hasWAF || hasTopLevel {
					return action, fmt.Errorf("RawHTTP must pass either desync_probe or the top-level single/sequence fields, not both")
				}
				if strings.TrimSpace(dp.Carrier.URL) == "" {
					return action, fmt.Errorf("RawHTTP desync_probe carrier URL is missing")
				}
				if dp.Smuggled == nil || dp.Follower == nil {
					return action, fmt.Errorf("RawHTTP desync_probe requires carrier, smuggled and follower")
				}
				if len(dp.Variants) > 6 {
					return action, fmt.Errorf("RawHTTP desync_probe has too many variants")
				}
				// A compiled probe embeds arbitrary smuggled request bytes on the
				// carrier connection; treat it as an ambiguous mutation on carrier.
				if err := addRequest("AMBIGUOUS", dp.Carrier.URL); err != nil {
					return action, err
				}
				return action, nil
			}
		}
		if hasWAF {
			if hasRequests || hasTopLevel {
				return action, fmt.Errorf("RawHTTP must pass either waf_differential or the top-level single/sequence fields, not both")
			}
			if wd.BenignBaseline == nil || wd.BlockedProbe == nil {
				return action, fmt.Errorf("RawHTTP waf_differential requires benign_baseline and blocked_probe")
			}
			if strings.TrimSpace(wd.BenignBaseline.URL) == "" || strings.TrimSpace(wd.BlockedProbe.URL) == "" {
				return action, fmt.Errorf("RawHTTP waf_differential baseline/probe URL is missing")
			}
			if len(wd.Variants) > 24 {
				return action, fmt.Errorf("RawHTTP waf_differential has too many variants")
			}
			if err := addShape(*wd.BenignBaseline); err != nil {
				return action, err
			}
			if err := addShape(*wd.BlockedProbe); err != nil {
				return action, err
			}
			// Compiled variants can carry bodies, chunked framing, or mutating
			// methods unless both calibration shapes are strictly read-only
			// with no body, no raw_wire, and no framing headers.
			if !isReadOnlyWAFShape(*wd.BenignBaseline) {
				if err := addRequest("AMBIGUOUS", wd.BenignBaseline.URL); err != nil {
					return action, err
				}
			}
			if !isReadOnlyWAFShape(*wd.BenignBaseline) || !isReadOnlyWAFShape(*wd.BlockedProbe) {
				if err := addRequest("AMBIGUOUS", wd.BlockedProbe.URL); err != nil {
					return action, err
				}
			}
			return action, nil
		}
		if hasRequests {
			if hasTopLevel {
				return action, fmt.Errorf("RawHTTP must pass either requests or the top-level single-request fields, not both")
			}
			if len(reqList) > 4 {
				return action, fmt.Errorf("RawHTTP requests must contain 1..4 requests, got %d", len(reqList))
			}
			for _, r := range reqList {
				if err := addShape(r); err != nil {
					return action, err
				}
			}
			return action, nil
		}
		if err := addShape(topLevel); err != nil {
			return action, err
		}
		return action, nil
	}
	var raw struct {
		Requests      []wireRequestShape `json:"requests"`
		Single        *wireRequestShape  `json:"single"`
		Count         int                `json:"count"`
		Mode          string             `json:"mode"`
		Rounds        int                `json:"rounds"`
		BetweenRounds *wireRequestShape  `json:"between_rounds"`
	}
	if err := json.Unmarshal(input, &raw); err != nil {
		return action, fmt.Errorf("invalid RaceHTTP input: %w", err)
	}
	switch strings.TrimSpace(raw.Mode) {
	case "", "last_byte_h1", "h2_single_packet":
	default:
		return action, fmt.Errorf("RaceHTTP has unknown mode %q", raw.Mode)
	}
	rounds := raw.Rounds
	if rounds == 0 {
		rounds = 1
	}
	if rounds < 1 || rounds > 25 {
		return action, fmt.Errorf("RaceHTTP rounds must be 1..25, got %d", rounds)
	}
	if raw.BetweenRounds != nil && rounds < 2 {
		return action, fmt.Errorf("RaceHTTP between_rounds requires rounds >= 2")
	}
	if len(raw.Requests) > 0 && raw.Single != nil {
		return action, fmt.Errorf("RaceHTTP must pass either requests or single, not both")
	}
	perRound := 0
	if len(raw.Requests) > 0 {
		if len(raw.Requests) < 2 || len(raw.Requests) > 32 {
			return action, fmt.Errorf("RaceHTTP requests must contain 2..32 requests, got %d", len(raw.Requests))
		}
		for _, r := range raw.Requests {
			if err := addShape(r); err != nil {
				return action, err
			}
		}
		perRound = len(raw.Requests)
	} else {
		if raw.Single == nil {
			return action, fmt.Errorf("RaceHTTP requests or single is required")
		}
		n := raw.Count
		if n == 0 {
			n = 2
		}
		if n < 2 || n > 32 {
			return action, fmt.Errorf("RaceHTTP count must be 2..32, got %d", n)
		}
		if err := addShape(*raw.Single); err != nil {
			return action, err
		}
		perRound = n
	}
	if raw.BetweenRounds != nil {
		if strings.TrimSpace(raw.BetweenRounds.URL) == "" && strings.TrimSpace(raw.BetweenRounds.RawWire) == "" {
			return action, fmt.Errorf("RaceHTTP between_rounds URL is missing")
		}
		if err := addShape(*raw.BetweenRounds); err != nil {
			return action, err
		}
	}
	total := rounds * perRound
	if raw.BetweenRounds != nil {
		total += rounds - 1
	}
	if total > 256 {
		return action, fmt.Errorf("RaceHTTP total requests (%d rounds x %d + between) exceed 256", rounds, perRound)
	}
	return action, nil
}

func classifyHTTPActionDetailed(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (statefulAction, error) {
	if toolName == "RawHTTP" || toolName == "RaceHTTP" {
		return classifyWireHTTPAction(toolName, input)
	}
	hosts, mutating, incomplete := classifyHTTPActionOther(toolName, input, renderedText, explicitMethod)
	action := statefulAction{hosts: hosts, mutating: mutating, incomplete: incomplete}
	if mutating || incomplete {
		action.mutationHosts = append([]string(nil), hosts...)
	}
	return action, nil
}

// ClassifyHTTPAction extracts target hosts and whether the action performs a
// mutating HTTP request across WebFetch, Bash/shell tools, and custom tools
// (including runScriptTool). RawHTTP/RaceHTTP are classified only from their
// declared URL fields; invalid wire input returns no hosts and mutating=true
// so legacy callers fail closed. A classification left incomplete by the
// runner nesting bound also reports mutating=true: it is not a confirmed
// read, and callers with only this verdict must fail closed on it.
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return nil, true
	}
	return action.hosts, action.mutating || action.incomplete
}

func classifyHTTPActionOther(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool, incomplete bool) {
	seen := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	if explicitMethod != "" {
		if len(input) > 0 {
			for _, t := range ExtractTargets(toolName, input) {
				addHost(t.Host)
			}
		}
		if renderedText != "" {
			extractHostsFromText(renderedText, addHost)
		}
		return hosts, isMutatingHTTPMethod(explicitMethod), false
	}

	if toolName == "WebFetch" {
		if len(input) > 0 {
			for _, t := range ExtractTargets(toolName, input) {
				addHost(t.Host)
			}
		}
		if renderedText != "" {
			extractHostsFromText(renderedText, addHost)
		}
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		return hosts, isMutatingHTTPMethod(in.Method), false
	}

	budget := newRunnerExpansionBudget()
	if cmd, isShell := extractShellCommandText(toolName, input, renderedText); isShell {
		astHosts, astMut, _, parsed, astIncomplete, _, _, _ := classifyShellCommandWithBudget(cmd, 0, budget)
		// A raw request line or a method override header mutates whatever
		// program carries it, including one the walk does not read as an HTTP
		// client (openssl s_client, nc, a here-string), so the command text is
		// checked directly as well.
		if mutatingRawRequestLineRe.MatchString(cmd) || methodOverrideMutating(cmd) {
			astMut = true
		}
		if parsed {
			// The parsed host list is authoritative, including
			// when it is empty and no statement was skipped:
			// rescanning the raw input would restore hosts the
			// shell never sends a request to, such as a URL in
			// a comment, and record them as baseline evidence.
			// Destinations a nested, runner or launcher reading
			// decoded (send-keys hexadecimal bytes, an expanded
			// positional) are already in the parsed list. The
			// raw rescan below is only for input that does not
			// parse as shell.
			for _, h := range astHosts {
				addHost(h)
			}
			return hosts, astMut, astIncomplete
		}
	}

	if len(input) > 0 {
		for _, t := range ExtractTargets(toolName, input) {
			addHost(t.Host)
		}
	}
	if inner, innerInput, _ := UnwrapExtraTool(toolName, input); inner == "py_exec" {
		// The JSON text escapes the quotes that the patterns for scripts need, so
		// the code is read decoded, as the script of python3 -c is.
		code := declaredFields(innerInput).Code
		return hosts, scriptPayloadMatchesMutatingHTTP("python", code, 0, budget) ||
			mutatingRawRequestLineRe.MatchString(code) || methodOverrideMutating(code), false
	}
	if renderedText != "" {
		extractHostsFromText(renderedText, addHost)
	}
	text := renderedText
	if text == "" && len(input) > 0 {
		text = string(input)
	}
	// The text and child paths report an unclassified runner payload
	// as a possible mutation directly, so no incomplete verdict is
	// left to carry here.
	execHosts, execMutating, _ := execWrapperHTTPAction(text, budget)
	for _, h := range execHosts {
		addHost(h)
	}
	mutating = textMatchesMutatingHTTP(text) || execMutating
	return hosts, mutating, false
}

// LeaseConflictError is the structured coordination error returned when a
// mutating call conflicts with another intent's active per-host mutation lease.
// Its model-facing text includes the holder intent summary, so Dreamer marks the
// resulting activity with coordination_error metadata and excludes it.
type LeaseConflictError struct {
	Host                    string
	HolderIntentID          int64
	HolderIntentSummary     string
	AgeSeconds              int64
	LastHeartbeatAgeSeconds int64
	TTLSeconds              int64
}

func (e *LeaseConflictError) Error() string {
	summaryNote := ""
	if summary := SanitizeLeaseSummary(e.HolderIntentSummary); summary != "" {
		summaryNote = fmt.Sprintf(" (%q)", summary)
	}
	return fmt.Sprintf(
		"mutation lease for host %s is held by intent #%d%s (held %ds, last heartbeat %ds ago, ttl %ds); "+
			"call lease_status or wait_for_lease (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck",
		e.Host, e.HolderIntentID, summaryNote, e.AgeSeconds, e.LastHeartbeatAgeSeconds, e.TTLSeconds,
	)
}

// CheckStatefulTool enforces the pre-mutation baseline gate and per-(task, host)
// mutation lease using the StatefulTargetGuard and StatefulActor on ctx. Only
// hosts with a mutating or unclassified request need a baseline or a lease.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return nil
	}
	mutationHosts, err := requireStatefulBaselines(g, actor, toolName, input, renderedText, explicitMethod)
	if err != nil {
		return err
	}
	if len(mutationHosts) == 0 {
		return nil
	}
	if acquired, conflictHost, st := g.acquireMutationLeasesStatus(actor.TaskID, mutationHosts, actor.IntentID, actor.IntentSummary); !acquired {
		err := &LeaseConflictError{
			Host:                    conflictHost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			AgeSeconds:              st.AgeSeconds,
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
		}
		markCoordinationError(ctx, toolName, err.Error())
		return err
	}
	return nil
}

// CheckStatefulBaseline enforces only the pre-mutation baseline check. Wire
// tools use it in the pre-tool hook so a malformed or later rejected call
// cannot acquire a host lease before the tool validates batch shape and egress;
// the tool handler runs CheckStatefulTool after validation and acquires leases.
func CheckStatefulBaseline(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return nil
	}
	_, err := requireStatefulBaselines(g, actor, toolName, input, renderedText, explicitMethod)
	return err
}

func requireStatefulBaselines(g *StatefulTargetGuard, actor StatefulActor, toolName string, input json.RawMessage, renderedText, explicitMethod string) ([]string, error) {
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return nil, fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return nil, fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	return action.mutationHosts, nil
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call, and refreshes the holder's heartbeat. An
// incomplete classification records nothing: its hosts were not inspected,
// so they are not baseline evidence.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil || action.mutating || action.incomplete || len(action.hosts) == 0 {
		return
	}
	for _, h := range action.hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
}
