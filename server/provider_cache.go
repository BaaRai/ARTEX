package server

import (
	"log"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// llmProviderCache memoizes one LLM provider per profile id so every agent
// bound or pinned to the same profile shares a single instance (one rate
// limiter). Builds are serialized per id: concurrent first callers for the
// same id share ONE build. The old read-miss / store-race built the provider
// twice and dropped the loser's instance, leaking its http.Client's idle
// connections (the llm.Provider interface exposes no Close) ÔÇö B8.
// A generation bump (invalidate, on any profile rotation) discards all entries;
// the next call rebuilds.
type llmProviderCache struct {
	mu      sync.Mutex
	gen     uint64
	entries map[int64]*provEntry
	perID   map[int64]*sync.Mutex // serializes builds for one id
}

func newLLMProviderCache() *llmProviderCache {
	return &llmProviderCache{
		entries: map[int64]*provEntry{},
		perID:   map[int64]*sync.Mutex{},
	}
}

// getOrBuild returns the cached entry for id, or builds it with build().
// Concurrent callers for the same id wait on the per-id lock and share the
// winner's result ÔÇö build() runs at most once per successful (id, generation)
// pair. ok=false from build() is not cached (a retry can succeed later). If the
// cache was invalidated while building, the result is discarded and getOrBuild
// retries internally: callers treat ok=false as "profile missing" and must not
// see a mid-flight rotation as a failure.
func (c *llmProviderCache) getOrBuild(id int64, build func() (llm.Provider, agent.Config, bool)) (llm.Provider, agent.Config, bool) {
	c.mu.Lock()
	if e := c.entries[id]; e != nil {
		c.mu.Unlock()
		return e.prov, e.cfg, true
	}
	m := c.perID[id]
	if m == nil {
		m = &sync.Mutex{}
		c.perID[id] = m
	}
	gen := c.gen
	c.mu.Unlock()

	m.Lock()
	// Recheck under the per-id lock: another caller for this id may have just
	// stored the entry while we were queuing.
	c.mu.Lock()
	if e := c.entries[id]; e != nil {
		c.mu.Unlock()
		m.Unlock()
		return e.prov, e.cfg, true
	}
	c.mu.Unlock()

	prov, cfg, ok := build()
	if !ok {
		m.Unlock()
		return nil, agent.Config{}, false
	}

	c.mu.Lock()
	if c.gen != gen {
		// Rotated mid-build: drop this result and retry with the fresh
		// generation (mirrors the old providerForProfile recursion).
		c.mu.Unlock()
		m.Unlock()
		log.Printf("[engine] LLM profile %d provider invalidated mid-build; rebuilding", id)
		return c.getOrBuild(id, build)
	}
	if e := c.entries[id]; e != nil { // lost a store race via another path
		c.mu.Unlock()
		m.Unlock()
		return e.prov, e.cfg, true
	}
	c.entries[id] = &provEntry{prov: prov, cfg: cfg}
	c.mu.Unlock()
	m.Unlock()
	return prov, cfg, true
}

// invalidate bumps the generation and drops all entries (profile rotation).
func (c *llmProviderCache) invalidate() {
	c.mu.Lock()
	c.gen++
	c.entries = map[int64]*provEntry{}
	c.mu.Unlock()
}

// seed stores an entry directly (tests: inject a fake provider without going
// through a real profile build).
func (c *llmProviderCache) seed(id int64, prov llm.Provider, cfg agent.Config) {
	c.mu.Lock()
	c.entries[id] = &provEntry{prov: prov, cfg: cfg}
	c.mu.Unlock()
}
