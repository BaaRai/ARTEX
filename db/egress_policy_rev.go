package db

import (
	"sync"
	"sync/atomic"
)

var (
	egressPolicyMu  sync.RWMutex
	egressPolicyRev atomic.Uint64
)

func init() {
	egressPolicyRev.Store(1)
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
