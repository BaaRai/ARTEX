package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubRevocableCloser struct {
	revoked atomic.Int32
	closed  atomic.Int32
}

func (s *stubRevocableCloser) Revoke() error {
	s.revoked.Add(1)
	return nil
}

func (s *stubRevocableCloser) Close() error {
	s.closed.Add(1)
	return nil
}

type stubPlainCloser struct {
	closed atomic.Int32
}

func (s *stubPlainCloser) Close() error {
	s.closed.Add(1)
	return nil
}

func TestActiveMCPRegistryRevokeAllAndStaleRegistration(t *testing.T) {
	reg := newActiveMCPRegistry()
	snap := reg.SnapshotAllGen()

	revocable := &stubRevocableCloser{}
	plain := &stubPlainCloser{}
	unreg1, ok := reg.Register(10, time.Unix(100, 0), snap, revocable)
	if !ok {
		t.Fatal("expected revocable registration to succeed")
	}
	defer unreg1()
	_, ok = reg.Register(10, time.Unix(100, 0), snap, plain)
	if !ok {
		t.Fatal("expected plain registration to succeed")
	}

	// An unregistered client must not be revoked.
	removed := &stubRevocableCloser{}
	unregRemoved, ok := reg.Register(10, time.Unix(100, 0), snap, removed)
	if !ok {
		t.Fatal("expected removed registration to succeed")
	}
	unregRemoved()
	unregRemoved() // idempotent

	reg.RevokeAll(10)

	if revocable.revoked.Load() != 1 || revocable.closed.Load() != 0 {
		t.Fatalf("revocable client: revoked=%d closed=%d, want 1/0", revocable.revoked.Load(), revocable.closed.Load())
	}
	if plain.closed.Load() != 1 {
		t.Fatalf("plain client: closed=%d, want 1", plain.closed.Load())
	}
	if removed.revoked.Load() != 0 || removed.closed.Load() != 0 {
		t.Fatalf("unregistered client was revoked/closed: %d/%d", removed.revoked.Load(), removed.closed.Load())
	}

	// Late registration using the pre-revoke generation snapshot is rejected and revoked.
	late := &stubRevocableCloser{}
	_, ok = reg.Register(10, time.Unix(200, 0), snap, late)
	if ok {
		t.Fatal("expected stale registration after RevokeAll to be rejected")
	}
	if late.revoked.Load() != 1 {
		t.Fatalf("late client revoked=%d, want 1", late.revoked.Load())
	}

	// A fresh snapshot after RevokeAll succeeds.
	freshSnap := reg.SnapshotAllGen()
	fresh := &stubRevocableCloser{}
	unregFresh, ok := reg.Register(10, time.Unix(200, 0), freshSnap, fresh)
	if !ok {
		t.Fatal("expected fresh registration to succeed")
	}
	unregFresh()
}

func TestActiveMCPRegistryRevokeThroughPreservesNewerRevision(t *testing.T) {
	reg := newActiveMCPRegistry()
	t1 := time.Unix(100, 0)
	t2 := time.Unix(200, 0)
	snap := reg.SnapshotAllGen()

	oldCl := &stubRevocableCloser{}
	zeroCl := &stubRevocableCloser{}
	newCl := &stubRevocableCloser{}
	if _, ok := reg.Register(7, t1, snap, oldCl); !ok {
		t.Fatal("register oldCl failed")
	}
	if _, ok := reg.Register(7, time.Time{}, snap, zeroCl); !ok {
		t.Fatal("register zeroCl failed")
	}
	if _, ok := reg.Register(7, t2, snap, newCl); !ok {
		t.Fatal("register newCl failed")
	}

	reg.RevokeThrough(7, t1)

	if oldCl.revoked.Load() != 1 || zeroCl.revoked.Load() != 1 {
		t.Fatalf("expected old and zero-revision clients to be revoked: old=%d zero=%d", oldCl.revoked.Load(), zeroCl.revoked.Load())
	}
	if newCl.revoked.Load() != 0 {
		t.Fatalf("newer revision client was revoked: %d", newCl.revoked.Load())
	}

	// Late registration at t1 fails; t2 succeeds.
	lateOld := &stubRevocableCloser{}
	if _, ok := reg.Register(7, t1, snap, lateOld); ok || lateOld.revoked.Load() != 1 {
		t.Fatalf("late t1 registration should be rejected and revoked: ok=%v revoked=%d", ok, lateOld.revoked.Load())
	}
	lateNew := &stubRevocableCloser{}
	if _, ok := reg.Register(7, t2, snap, lateNew); !ok || lateNew.revoked.Load() != 0 {
		t.Fatalf("t2 registration should succeed: ok=%v revoked=%d", ok, lateNew.revoked.Load())
	}
}

func TestActiveMCPRegistryConcurrent(t *testing.T) {
	reg := newActiveMCPRegistry()
	var wg sync.WaitGroup
	base := time.Unix(1000, 0)

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				snap := reg.SnapshotAllGen()
				rev := base.Add(time.Duration(i) * time.Second)
				cl := &stubRevocableCloser{}
				unreg, ok := reg.Register(int64(idx%3+1), rev, snap, cl)
				if ok {
					unreg()
				}
				if i%10 == 0 {
					reg.RevokeThrough(int64(idx%3+1), rev)
				}
				if i%25 == 0 {
					reg.RevokeAll(int64(idx%3 + 1))
				}
			}
		}(g)
	}
	wg.Wait()
}
