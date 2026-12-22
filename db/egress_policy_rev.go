package db

import (
	"sync"
	"sync/atomic"
	"time"
)

var (
	egressPolicyMu  sync.RWMutex
	egressPolicyRev atomic.Uint64
)

func init() {
	// Seed from wall-clock microseconds so a panel restart advances past any
	// revision retained by a surviving runner (while staying within JS safe
	// integer range and strictly monotonic within this process via Add(1)).
	seed := time.Now().UnixMicro()
	if seed <= 0 {
		seed = 1
	}
	egressPolicyRev.Store(uint64(seed))
}

// RLockEgressPolicy acquires a shared lock so reading a task's egress policy
// from Postgres and capturing CurrentEgressPolicyRev observe one consistent
// revision across concurrent scope/deny mutations.
func RLockEgressPolicy() func() {
	egressPolicyMu.RLock()
	return egressPolicyMu.RUnlock
}

// CurrentEgressPolicyRev returns the current monotonic egress policy revision
// (>= 1). Call while holding RLockEgressPolicy when pairing it with a DB read.
func CurrentEgressPolicyRev() uint64 {
	v := egressPolicyRev.Load()
	if v == 0 {
		return 1
	}
	return v
}

// BumpEgressPolicyRev advances the monotonic egress policy revision after a
// scope or deny-rule mutation commits, allowing runners to reject stale policy
// applications from concurrent Exec or reconcile requests.
func BumpEgressPolicyRev() uint64 {
	egressPolicyMu.Lock()
	defer egressPolicyMu.Unlock()
	return egressPolicyRev.Add(1)
}
