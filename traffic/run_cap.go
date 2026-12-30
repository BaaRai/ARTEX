package traffic

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// runEnforcer holds one run's enforced per-request caps in the recording proxy:
// the rate cap (A, per request, for every connection of the run) and the
// mutation cap (B, the pause for loops of state-changing requests). One run has
// one enforcer, so its buckets and counts are shared across all its requests. A
// nil *runEnforcer enforces nothing.
type runEnforcer struct {
	rate *ratecap.RunLimiter
	mut  *ratecap.MutationGuard
}

// SetRunCapResolver installs the function the recording proxy asks for a task's
// enforced per-run caps. The server sets it from the task's stored caps. The
// third return reports whether the resolver knows the task: a task it does not
// know (yet) is not cached, so the caps are read once the task is known rather
// than fixed to off for the life of the process. Until the resolver is set, and
// for a known task with off caps, the recording proxy enforces nothing new and
// the request path is unchanged.
func (t *Traffic) SetRunCapResolver(fn func(taskID string) (ratecap.RateCap, ratecap.MutationCap, bool)) {
	if t == nil {
		return
	}
	t.runCaps.Store(&fn)
}

// runEnforcerFor returns the enforcer for taskID, building it once from the
// resolver and caching it. A known task with off caps caches a nil enforcer, so
// the resolver is asked at most once for it. A task the resolver does not know
// is NOT cached: the next request asks again, so a task whose caps are not yet
// visible is not fixed to off. The returned pointer may be nil; its enforce
// method is nil-safe. ForgetRun drops a finished task's entry.
func (t *Traffic) runEnforcerFor(taskID string) *runEnforcer {
	if t == nil || taskID == "" {
		return nil
	}
	if v, ok := t.runEnforcers.Load(taskID); ok {
		return v.(*runEnforcer)
	}
	fnp := t.runCaps.Load()
	if fnp == nil {
		return nil // no resolver yet: do not cache, so a later resolver is used
	}
	rate, mut, known := (*fnp)(taskID)
	if !known {
		return nil // unknown task: do not cache, ask again on the next request
	}
	var e *runEnforcer
	if !rate.Off() || !mut.Off() {
		e = &runEnforcer{}
		if !rate.Off() {
			e.rate = ratecap.NewRunLimiter(rate, nil)
		}
		if !mut.Off() {
			e.mut = ratecap.NewMutationGuard(mut, nil)
		}
	}
	v, _ := t.runEnforcers.LoadOrStore(taskID, e)
	return v.(*runEnforcer)
}

// ForgetRun drops a task's cached enforcer when the task is finished or deleted,
// so the map does not keep an entry per task for the life of the process.
func (t *Traffic) ForgetRun(taskID string) {
	if t == nil || taskID == "" {
		return
	}
	t.runEnforcers.Delete(taskID)
}

// enforce applies the run's caps to one request the recording proxy is about to
// forward. It returns a refusal response to set on the flow, or nil to let the
// request go. A refused or cancelled request is never forwarded, so a capped run
// never sends over the cap. ctx is the request's context; the bounded rate wait
// honors it. The per-host bucket is keyed by the target host without the port,
// so a scan of ports cannot multiply the rate.
func (e *runEnforcer) enforce(ctx context.Context, method string, u *url.URL) *mproxy.Response {
	if resp := e.enforceRate(ctx, u); resp != nil {
		return resp
	}
	return e.enforceMutation(method, u)
}

// enforceRate applies the per-run and per-host request rate cap. It is the
// verb-independent half of enforce: the recorder runs it at Requestheaders,
// before rewrite rules. The per-host bucket is keyed by the target host without
// the port, so a scan of ports cannot multiply the rate.
func (e *runEnforcer) enforceRate(ctx context.Context, u *url.URL) *mproxy.Response {
	if e == nil || u == nil || e.rate == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if retry, err := e.rate.Acquire(ctx, key); err != nil {
		if errors.Is(err, ratecap.ErrRateLimited) {
			return runCapRefusal("[ARTEX-PROXY: run rate cap exceeded, retry later]", retry)
		}
		// The request's context ended while the cap held it: the caller is
		// gone, so the request is not forwarded.
		return runCapRefusal("[ARTEX-PROXY: request stopped while the rate cap held it]", 0)
	}
	return nil
}

// enforceMutation applies the per-run pause for loops of state-changing
// requests. It keys on the verb and path, so the recorder runs it after the
// request rewrite rules (a set_method rule can turn a safe verb into a mutating
// one); the method and path passed here must be the ones that will be forwarded.
func (e *runEnforcer) enforceMutation(method string, u *url.URL) *mproxy.Response {
	if e == nil || u == nil || e.mut == nil {
		return nil
	}
	if retry, ok := e.mut.Check(u.Hostname(), method, u.Path); !ok {
		return runCapRefusal("[ARTEX-PROXY: this endpoint is paused after a loop of state-changing requests, retry later]", retry)
	}
	return nil
}

// runCapRefusal answers a request the run's cap refused, with Retry-After when a
// wait is known. It is the proxyRefusal shape (429, plain text) plus the header.
func runCapRefusal(body string, retry time.Duration) *mproxy.Response {
	h := http.Header{
		"Content-Type":   []string{"text/plain; charset=utf-8"},
		"Content-Length": []string{strconv.Itoa(len(body))},
	}
	if retry > 0 {
		h.Set("Retry-After", ratecap.RetryAfterSeconds(retry))
	}
	return &mproxy.Response{StatusCode: http.StatusTooManyRequests, Header: h, Body: []byte(body)}
}
