package qai

import (
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"
)

// ProviderStore is the persistence seam used by Engine. The database
// implementation lives in db/quartex.go; nil is allowed (env-only operation).
type ProviderStore interface {
	ListQAIProviders() ([]ProviderConfig, error)
	CreateQAIJob(*Job) error
	UpdateQAIJob(*Job) error
	ListQAIJobs(limit int) ([]Job, error)
	GetQAIJob(id int64) (*Job, error)
}

// Engine owns the configured providers, their clients and the job history.
// It is safe for concurrent use; provider configs are immutable after Reload.
type Engine struct {
	mu        sync.RWMutex
	store     ProviderStore
	providers map[int64]ProviderConfig
	clients   map[int64]*Client
	adapters  map[int64]*Adapter
	jobs      map[int64]*Job
	activeID  int64
	nextJobID int64
}

// NewEngine builds an empty engine. Call Reload (or SetProviders) before use.
func NewEngine(store ProviderStore) *Engine {
	return &Engine{
		store: store, providers: map[int64]ProviderConfig{}, clients: map[int64]*Client{},
		adapters: map[int64]*Adapter{}, jobs: map[int64]*Job{},
	}
}

// Reload rebuilds providers from the store and the environment. DB providers
// take precedence on id; environment-only providers get negative ids.
func (e *Engine) Reload(ctx context.Context) error {
	var cfgs []ProviderConfig
	if e.store != nil {
		rows, err := e.store.ListQAIProviders()
		if err != nil {
			return fmt.Errorf("list QAI providers: %w", err)
		}
		cfgs = append(cfgs, rows...)
	}
	if env, err := FromEnv(); err == nil {
		for i := range env {
			env[i].ID = -int64(i + 1)
			cfgs = append(cfgs, env[i])
		}
	} else if os.Getenv("ARTEX_QAI_VENDOR") != "" || os.Getenv("ARTEX_QAI_PROVIDERS") != "" {
		log.Printf("[qai] environment config ignored: %v", err)
	}
	return e.SetProviders(cfgs)
}

// SetProviders validates and installs a provider set atomically.
func (e *Engine) SetProviders(cfgs []ProviderConfig) error {
	providers := make(map[int64]ProviderConfig, len(cfgs))
	clients := make(map[int64]*Client, len(cfgs))
	adapters := make(map[int64]*Adapter, len(cfgs))
	var active int64
	for _, c := range cfgs {
		if !c.Enabled {
			continue
		}
		if err := c.Validate(); err != nil {
			return fmt.Errorf("QAI provider %q: %w", c.Name, err)
		}
		c = c.Clone()
		client, err := NewClient(c)
		if err != nil {
			return fmt.Errorf("QAI provider %q client: %w", c.Name, err)
		}
		adapter, err := NewAdapter(c.Vendor)
		if err != nil {
			return fmt.Errorf("QAI provider %q adapter: %w", c.Name, err)
		}
		if _, dup := providers[c.ID]; dup {
			return fmt.Errorf("duplicate QAI provider id %d", c.ID)
		}
		providers[c.ID] = c
		clients[c.ID] = client
		adapters[c.ID] = adapter
		if c.Active && active == 0 {
			active = c.ID
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.providers, e.clients, e.adapters = providers, clients, adapters
	if active != 0 {
		e.activeID = active
	} else if _, ok := providers[e.activeID]; !ok {
		// Prefer the highest-priority provider when no explicit active one exists.
		keys := make([]int64, 0, len(providers))
		for id := range providers {
			keys = append(keys, id)
		}
		sort.Slice(keys, func(i, j int) bool { return providers[keys[i]].Priority > providers[keys[j]].Priority })
		if len(keys) > 0 {
			e.activeID = keys[0]
		} else {
			e.activeID = 0
		}
	}
	return nil
}

// Providers returns redacted copies for the API/UI.
func (e *Engine) Providers() []ProviderConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]ProviderConfig, 0, len(e.providers))
	for _, c := range e.providers {
		c.APIKeyHint = Hint(c.APIKey)
		c.APIKey = ""
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Active returns the active provider config (including its credential).
func (e *Engine) Active() (ProviderConfig, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	c, ok := e.providers[e.activeID]
	return c, ok
}

// Select finds a usable provider by vendor id and required capability. An
// empty vendor selects the active provider. Any provider supporting the
// capability is considered when the active one cannot serve it.
func (e *Engine) Select(vendor string, cap Capability) (ProviderConfig, *Client, *Adapter, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if len(e.providers) == 0 {
		return ProviderConfig{}, nil, nil, fmt.Errorf("no Quantum AI providers configured (see System → QUARTEX or ARTEX_QAI_*)")
	}
	ids := make([]int64, 0, len(e.providers))
	hasActive := false
	if _, ok := e.providers[e.activeID]; ok {
		ids = append(ids, e.activeID)
		hasActive = true
	}
	for id := range e.providers {
		if !hasActive || id != e.activeID {
			ids = append(ids, id)
		}
	}
	var firstErr error
	for _, id := range ids {
		c := e.providers[id]
		if vendor != "" && string(c.Vendor) != vendor {
			continue
		}
		v, _ := VendorByID(c.Vendor)
		if cap != "" && !v.Supports(cap) {
			continue
		}
		return c, e.clients[id], e.adapters[id], nil
	}
	if firstErr != nil {
		return ProviderConfig{}, nil, nil, firstErr
	}
	return ProviderConfig{}, nil, nil, fmt.Errorf("no QAI provider supports vendor=%q capability=%q", vendor, cap)
}

// Submit runs a job synchronously: submit, then poll until terminal or until
// the request's max_wait_ms (default 30s) elapses. The job is persisted when a
// store is configured, so every quantum operation is auditable.
func (e *Engine) Submit(ctx context.Context, vendor string, req Request) (*Job, error) {
	if _, err := ParseJobKind(string(req.Kind)); err != nil {
		return nil, err
	}
	cap := CapCircuit
	switch req.Kind {
	case JobQUBO:
		cap = CapAnnealing
	case JobInference:
		cap = CapInference
	case JobQRNG:
		cap = CapQRNG
	case JobSample:
		cap = CapSampling
	}
	cfg, client, adapter, err := e.Select(vendor, cap)
	if err != nil {
		return nil, err
	}
	job, res, err := adapter.Submit(ctx, client, cfg, req)
	if err != nil {
		return nil, err
	}
	job.ProviderID = cfg.ID
	job.Request = MarshalRequest(req)
	job.State = StateQueued
	job.CreatedAt, job.UpdatedAt = time.Now(), time.Now()
	if err := e.saveJob(job); err != nil {
		log.Printf("[qai] persist job: %v", err)
	}
	if res != nil {
		job.State = res.State
		job.Result = MarshalResult(*res)
		_ = e.saveJob(job)
		return job, nil
	}
	wait := 30 * time.Second
	if raw := req.Params["max_wait_ms"]; raw != nil {
		switch n := raw.(type) {
		case float64:
			wait = time.Duration(n) * time.Millisecond
		case int:
			wait = time.Duration(n) * time.Millisecond
		}
	}
	if wait > 5*time.Minute {
		wait = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		res, err := adapter.Poll(ctx, client, cfg, job)
		if err != nil {
			job.State, job.Error, job.UpdatedAt = StateFailed, err.Error(), time.Now()
			_ = e.saveJob(job)
			return nil, err
		}
		job.State = res.State
		job.Result = MarshalResult(*res)
		job.UpdatedAt = time.Now()
		_ = e.saveJob(job)
		if res.State.Terminal() {
			if res.State == StateFailed {
				return job, fmt.Errorf("QAI job failed: %s", res.Values["error"])
			}
			return job, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("QAI job %s timed out: %w", job.ExternalID, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// CancelJob cancels a submitted job by its internal id.
func (e *Engine) CancelJob(ctx context.Context, id int64) error {
	job, err := e.GetJob(id)
	if err != nil {
		return err
	}
	e.mu.RLock()
	cfg, ok := e.providers[job.ProviderID]
	client, cok := e.clients[job.ProviderID]
	adapter, aok := e.adapters[job.ProviderID]
	e.mu.RUnlock()
	if !ok || !cok || !aok {
		return fmt.Errorf("provider %d for job %d is no longer configured", job.ProviderID, id)
	}
	if err := adapter.Cancel(ctx, client, cfg, job); err != nil {
		return err
	}
	job.State, job.UpdatedAt = StateCanceled, time.Now()
	return e.saveJob(job)
}

// Random returns vendor-provided quantum random bytes.
func (e *Engine) Random(ctx context.Context, vendor string, count int) ([]byte, error) {
	cfg, client, adapter, err := e.Select(vendor, CapQRNG)
	if err != nil {
		return nil, err
	}
	return adapter.Random(ctx, client, cfg, count)
}

func (e *Engine) saveJob(job *Job) error {
	e.mu.Lock()
	if job.ID == 0 {
		e.nextJobID++
		job.ID = -e.nextJobID // negative = in-memory placeholder until persisted
	}
	cp := *job
	e.jobs[job.ID] = &cp
	e.mu.Unlock()
	if e.store == nil {
		return nil
	}
	if job.ID < 0 {
		old := job.ID
		if err := e.store.CreateQAIJob(job); err != nil {
			return err
		}
		e.mu.Lock()
		delete(e.jobs, old)
		e.jobs[job.ID] = job
		e.mu.Unlock()
		return nil
	}
	return e.store.UpdateQAIJob(job)
}

// GetJob returns a job by internal id (memory first, then store).
func (e *Engine) GetJob(id int64) (*Job, error) {
	e.mu.RLock()
	if j := e.jobs[id]; j != nil {
		cp := *j
		e.mu.RUnlock()
		return &cp, nil
	}
	e.mu.RUnlock()
	if e.store != nil {
		return e.store.GetQAIJob(id)
	}
	return nil, fmt.Errorf("QAI job %d not found", id)
}

// ListJobs returns recent jobs, newest first.
func (e *Engine) ListJobs(limit int) []Job {
	if limit <= 0 {
		limit = 50
	}
	var out []Job
	e.mu.RLock()
	for _, j := range e.jobs {
		out = append(out, *j)
	}
	e.mu.RUnlock()
	if e.store != nil {
		if rows, err := e.store.ListQAIJobs(limit); err == nil {
			seen := map[int64]bool{}
			for _, j := range out {
				seen[j.ID] = true
			}
			for _, j := range rows {
				if !seen[j.ID] {
					out = append(out, j)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
