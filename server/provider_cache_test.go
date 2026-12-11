package server

import (
	"context"
	"iter"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// fakeBuildProv is a distinct provider instance per build, so tests can tell
// builds apart by n.
type fakeBuildProv struct{ n int64 }

func (f *fakeBuildProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}
func (f *fakeBuildProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

// TestProviderCacheConcurrentFirstCallsBuildOnce: N goroutines racing on the
// same unknown id must produce exactly ONE build (B8 regression: the old
// read-miss / store-race built twice and dropped the loser's provider, leaking
// its http.Client connections).
func TestProviderCacheConcurrentFirstCallsBuildOnce(t *testing.T) {
	c := newLLMProviderCache()
	var builds int32
	var ord int64
	build := func() (llm.Provider, agent.Config, bool) {
		n := atomic.AddInt64(&ord, 1)
		time.Sleep(15 * time.Millisecond) // widen the race window
		atomic.AddInt32(&builds, 1)
		return &fakeBuildProv{n: n}, agent.Config{}, true
	}

	const n = 8
	type res struct {
		prov llm.Provider
		ok   bool
	}
	ch := make(chan res, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			prov, _, ok := c.getOrBuild(7, build)
			ch <- res{prov: prov, ok: ok}
		}()
	}
	wg.Wait()
	close(ch)

	got := make(map[*fakeBuildProv]bool)
	for r := range ch {
		if !r.ok {
			t.Fatalf("call failed: ok=false")
		}
		got[r.prov.(*fakeBuildProv)] = true
	}
	if len(got) != 1 {
		t.Fatalf("want every caller to share ONE provider instance, got %d distinct", len(got))
	}
	if b := atomic.LoadInt32(&builds); b != 1 {
		t.Fatalf("want exactly 1 build, got %d", b)
	}
	// A later sequential call must reuse the entry, not rebuild.
	if _, _, ok := c.getOrBuild(7, build); !ok {
		t.Fatal("cached lookup failed")
	}
	if b := atomic.LoadInt32(&builds); b != 1 {
		t.Fatalf("cached lookup rebuilt: builds=%d", b)
	}
}

// TestProviderCacheDistinctIDsBuildIndependently: two different ids never share
// an entry.
func TestProviderCacheDistinctIDsBuildIndependently(t *testing.T) {
	c := newLLMProviderCache()
	builds := new(int32)
	var ord int64
	build := func() (llm.Provider, agent.Config, bool) {
		n := atomic.AddInt64(&ord, 1)
		atomic.AddInt32(builds, 1)
		return &fakeBuildProv{n: n}, agent.Config{}, true
	}

	p1, _, ok1 := c.getOrBuild(1, build)
	p2, _, ok2 := c.getOrBuild(2, build)
	if !ok1 || !ok2 {
		t.Fatalf("want both ok, got %v %v", ok1, ok2)
	}
	if p1.(*fakeBuildProv).n == p2.(*fakeBuildProv).n {
		t.Fatal("distinct ids shared one provider instance")
	}
}

// TestProviderCacheInvalidateRebuilds: a generation bump drops all entries; the
// next call builds fresh.
func TestProviderCacheInvalidateRebuilds(t *testing.T) {
	c := newLLMProviderCache()
	var builds int32
	var ord int64
	build := func() (llm.Provider, agent.Config, bool) {
		n := atomic.AddInt64(&ord, 1)
		atomic.AddInt32(&builds, 1)
		return &fakeBuildProv{n: n}, agent.Config{}, true
	}

	first, _, _ := c.getOrBuild(3, build)
	c.invalidate()
	second, _, ok := c.getOrBuild(3, build)
	if !ok {
		t.Fatal("post-invalidate build failed")
	}
	if first.(*fakeBuildProv).n == second.(*fakeBuildProv).n {
		t.Fatal("invalidation did not force a rebuild")
	}
	if b := atomic.LoadInt32(&builds); b != 2 {
		t.Fatalf("want 2 total builds, got %d", b)
	}
}

// TestProviderCacheStaleGenerationMidBuildRetries: if the cache is invalidated
// while a build is in flight, the result is NOT cached under the stale
// generation and the caller still succeeds via an internal retry (mirrors the
// old providerForProfile recursion: callers treat ok=false as "profile
// missing" and would fall back wrongly).
func TestProviderCacheStaleGenerationMidBuildRetries(t *testing.T) {
	c := newLLMProviderCache()
	var builds int32
	build := func() (llm.Provider, agent.Config, bool) {
		n := atomic.AddInt32(&builds, 1)
		if n == 1 {
			c.invalidate() // simulate a profile rotation racing the build
		}
		return &fakeBuildProv{n: int64(n)}, agent.Config{}, true
	}
	prov, _, ok := c.getOrBuild(9, build)
	if !ok {
		t.Fatal("stale-generation build reported failure")
	}
	if b := atomic.LoadInt32(&builds); b != 2 {
		t.Fatalf("want retry build (2 total), got %d", b)
	}
	// The cached entry must be the FRESH build, not the stale one, and callers
	// always receive exactly the cached instance.
	again, _, _ := c.getOrBuild(9, build)
	if again.(*fakeBuildProv).n != prov.(*fakeBuildProv).n {
		t.Fatal("caller received a provider different from the cached one")
	}
}

// TestProviderCacheFailuresAreNotCached: an unsuccessful build must not poison
// the cache — the next call retries.
func TestProviderCacheFailuresAreNotCached(t *testing.T) {
	c := newLLMProviderCache()
	var attempts int32
	build := func() (llm.Provider, agent.Config, bool) {
		a := atomic.AddInt32(&attempts, 1)
		if a < 3 {
			return nil, agent.Config{}, false // missing API key, bad format, ...
		}
		return &fakeBuildProv{n: int64(a)}, agent.Config{}, true
	}
	if _, _, ok := c.getOrBuild(5, build); ok {
		t.Fatal("first failing build reported ok")
	}
	if _, _, ok := c.getOrBuild(5, build); ok {
		t.Fatal("second failing build reported ok")
	}
	if _, _, ok := c.getOrBuild(5, build); !ok {
		t.Fatal("third build (now healthy) still failed")
	}
	if a := atomic.LoadInt32(&attempts); a != 3 {
		t.Fatalf("want 3 attempts, got %d", a)
	}
}
