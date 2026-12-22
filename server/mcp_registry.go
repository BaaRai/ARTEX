package server

import (
	"context"
	"io"
	"sync"
	"time"
)

type activeMCPEntry struct {
	revision time.Time
	closer   io.Closer
}

type activeMCPSetup struct {
	revision time.Time
	cancel   context.CancelFunc
}

// activeMCPRegistry tracks live MCP clients opened by assembled agent runs so
// disabling, deleting, or changing the connection/credentials of an MCP server
// immediately revokes existing clients (stopping legacy SSE reconnect loops and
// cancelling in-flight Streamable HTTP requests) without aborting running tasks.
// All methods are safe on a nil receiver.
type activeMCPRegistry struct {
	mu      sync.Mutex
	nextID  uint64
	allGen  map[int64]uint64
	minRev  map[int64]time.Time
	entries map[int64]map[uint64]activeMCPEntry
	setups  map[int64]map[uint64]activeMCPSetup
}

func newActiveMCPRegistry() *activeMCPRegistry {
	return &activeMCPRegistry{
		allGen:  make(map[int64]uint64),
		minRev:  make(map[int64]time.Time),
		entries: make(map[int64]map[uint64]activeMCPEntry),
		setups:  make(map[int64]map[uint64]activeMCPSetup),
	}
}

// SnapshotAllGen returns a copy of the per-server RevokeAll generations taken
// before reading MCP configuration from Postgres.
func (r *activeMCPRegistry) SnapshotAllGen() map[int64]uint64 {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.allGen) == 0 {
		return nil
	}
	snap := make(map[int64]uint64, len(r.allGen))
	for id, gen := range r.allGen {
		snap[id] = gen
	}
	return snap
}

func (r *activeMCPRegistry) isStaleLocked(mcpID int64, rev time.Time, snapAllGen map[int64]uint64) bool {
	if r.allGen[mcpID] != snapAllGen[mcpID] {
		return true
	}
	if cut := r.minRev[mcpID]; !cut.IsZero() && (rev.IsZero() || !rev.After(cut)) {
		return true
	}
	return false
}

// IsStale reports whether an MCP snapshot read under snapAllGen at revision rev
// has since been disabled, deleted, or superseded by a connection change.
func (r *activeMCPRegistry) IsStale(mcpID int64, rev time.Time, snapAllGen map[int64]uint64) bool {
	if r == nil || mcpID <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.isStaleLocked(mcpID, rev, snapAllGen)
}

// Register tracks cl for mcpID unless the snapshot has already been withdrawn.
// When withdrawn, cl is revoked immediately outside the lock and ok is false.
func (r *activeMCPRegistry) Register(mcpID int64, rev time.Time, snapAllGen map[int64]uint64, cl io.Closer) (func(), bool) {
	if r == nil || mcpID <= 0 || cl == nil {
		return func() {}, true
	}
	r.mu.Lock()
	if r.isStaleLocked(mcpID, rev, snapAllGen) {
		r.mu.Unlock()
		revokeMCPCloser(cl)
		return func() {}, false
	}
	r.nextID++
	entryID := r.nextID
	bucket := r.entries[mcpID]
	if bucket == nil {
		bucket = make(map[uint64]activeMCPEntry)
		r.entries[mcpID] = bucket
	}
	bucket[entryID] = activeMCPEntry{revision: rev, closer: cl}
	r.mu.Unlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			r.mu.Lock()
			if b := r.entries[mcpID]; b != nil {
				delete(b, entryID)
				if len(b) == 0 {
					delete(r.entries, mcpID)
				}
			}
			r.mu.Unlock()
		})
	}
	return unregister, true
}

// WatchSetup derives a context cancelled immediately if mcpID is revoked while
// a connection or initialization is still in flight (before Register is called).
// If the snapshot is already stale, it returns (nil, func(){}, false).
func (r *activeMCPRegistry) WatchSetup(ctx context.Context, mcpID int64, rev time.Time, snapAllGen map[int64]uint64) (context.Context, func(), bool) {
	if r == nil || mcpID <= 0 {
		return ctx, func() {}, true
	}
	watchCtx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	if r.isStaleLocked(mcpID, rev, snapAllGen) {
		r.mu.Unlock()
		cancel()
		return nil, func() {}, false
	}
	r.nextID++
	setupID := r.nextID
	bucket := r.setups[mcpID]
	if bucket == nil {
		bucket = make(map[uint64]activeMCPSetup)
		r.setups[mcpID] = bucket
	}
	bucket[setupID] = activeMCPSetup{revision: rev, cancel: cancel}
	r.mu.Unlock()

	var once sync.Once
	done := func() {
		once.Do(func() {
			r.mu.Lock()
			if b := r.setups[mcpID]; b != nil {
				delete(b, setupID)
				if len(b) == 0 {
					delete(r.setups, mcpID)
				}
			}
			r.mu.Unlock()
			cancel()
		})
	}
	return watchCtx, done, true
}

// RevokeAll withdraws every active client for mcpID, cancels any in-flight setup
// contexts, and bumps its generation so late registrations are rejected.
func (r *activeMCPRegistry) RevokeAll(mcpID int64) {
	if r == nil || mcpID <= 0 {
		return
	}
	r.mu.Lock()
	r.allGen[mcpID]++
	bucket := r.entries[mcpID]
	delete(r.entries, mcpID)
	closers := make([]io.Closer, 0, len(bucket))
	for _, e := range bucket {
		closers = append(closers, e.closer)
	}
	sBucket := r.setups[mcpID]
	delete(r.setups, mcpID)
	cancels := make([]context.CancelFunc, 0, len(sBucket))
	for _, s := range sBucket {
		cancels = append(cancels, s.cancel)
	}
	r.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, cl := range closers {
		revokeMCPCloser(cl)
	}
}

// RevokeThrough withdraws active clients and in-flight setups for mcpID whose
// configuration revision is unknown or not newer than oldRev, while keeping
// newer revisions alive.
func (r *activeMCPRegistry) RevokeThrough(mcpID int64, oldRev time.Time) {
	if r == nil || mcpID <= 0 {
		return
	}
	if oldRev.IsZero() {
		r.RevokeAll(mcpID)
		return
	}
	r.mu.Lock()
	if oldRev.After(r.minRev[mcpID]) {
		r.minRev[mcpID] = oldRev
	}
	var closers []io.Closer
	if bucket := r.entries[mcpID]; bucket != nil {
		for id, e := range bucket {
			if e.revision.IsZero() || !e.revision.After(oldRev) {
				closers = append(closers, e.closer)
				delete(bucket, id)
			}
		}
		if len(bucket) == 0 {
			delete(r.entries, mcpID)
		}
	}
	var cancels []context.CancelFunc
	if sBucket := r.setups[mcpID]; sBucket != nil {
		for id, s := range sBucket {
			if s.revision.IsZero() || !s.revision.After(oldRev) {
				cancels = append(cancels, s.cancel)
				delete(sBucket, id)
			}
		}
		if len(sBucket) == 0 {
			delete(r.setups, mcpID)
		}
	}
	r.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, cl := range closers {
		revokeMCPCloser(cl)
	}
}

func revokeMCPCloser(cl io.Closer) {
	if cl == nil {
		return
	}
	if rv, ok := cl.(interface{ Revoke() error }); ok {
		_ = rv.Revoke()
		return
	}
	_ = cl.Close()
}
