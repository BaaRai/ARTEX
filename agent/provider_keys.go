package agent

// Per-request API-key rotation transport for multi-key LLM profiles.
//
// Layering (outermost first) when a profile carries more than one key:
//
//	SDK -> [affinity] -> keyRingTransport -> quotaAwareTransport -> base/guard
//
// The ring picks the next healthy key (round-robin, skipping keys in
// cooldown), clones the request, resets its body via GetBody and rewrites
// the format's standard auth header (Anthropic: x-api-key; OpenAI and
// OpenAI-Responses: Authorization: Bearer). The inner quota transport then
// classifies 429s and normalizes explicit quota exhaustion to 402 exactly
// as before. On a quota-classified failure (402 after normalization, or a
// raw quota 429 if the ring is ever wired without the quota transport) or
// an auth failure (401/403) the failed key is cooled down and the request
// is retried with the next healthy key — at most once per healthy key per
// RoundTrip — before any response reaches the SDK, so streaming is safe:
// nothing has been committed to the caller yet. When no healthy untried
// key remains (or the body cannot be replayed) the last response is
// returned exactly as the quota transport produced it, preserving the
// 402 failover signal llmpool relies on.
//
// An ordinary (non-quota) 429 is NOT retried inside RoundTrip: the key is
// cooled down for Retry-After (or a short default) and the 429 is returned
// so the SDK's own backoff paces the retry; the SDK's next attempt
// re-enters the ring and lands on a different healthy key.
//
// With a single key the ring is never installed (NewProvider gates on
// len(keys) > 1) and keyRingTransport.active() also refuses to engage, so
// single-key wire behavior is byte-identical to before. Bedrock-gateway
// is excluded in NewProvider: its transport sets its own token header.
//
// Key material is never logged; rotation logs carry key indexes only.

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// Cooldown policy for a key that just failed. Retry-After (when the provider
// sends a parseable one) wins for quota/rate-limit failures, clamped to
// [1s, keyCooldownMax]; otherwise the per-kind defaults below apply. Auth
// failures are treated as key-invalid and always cool down far longer,
// because a revoked/typo'd key will not recover in seconds.
const (
	keyAuthCooldown            = 10 * time.Minute
	keyRateLimitCooldown       = 30 * time.Second
	keyCooldownMax             = 30 * time.Minute
	keyCooldownMin             = time.Second
	keyErrorBodyLimit    int64 = 1 << 20 // mirrors quotaAwareTransport's 429 read cap
)

// keyQuotaCooldownLadder is the default quota cooldown by consecutive
// failure count (1st, 2nd, 3rd+), capped at the last rung.
var keyQuotaCooldownLadder = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// splitAPIKeyList splits a raw key string on commas and newlines, trims each
// part and drops empties. Order is preserved; deduplication is cleanAPIKeys.
func splitAPIKeyList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cleanAPIKeys flattens raw key strings (each possibly a comma/newline list)
// into an ordered, trimmed, de-duplicated keyring with empties dropped.
func cleanAPIKeys(raws []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range raws {
		for _, k := range splitAPIKeyList(raw) {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

// effectiveAPIKeys resolves the ordered keyring for a config: APIKeys when
// they yield at least one key, otherwise the legacy scalar APIKey (itself
// split on commas/newlines for configs built by hand). The result is
// trimmed, de-duplicated preserving order, with empties dropped.
func effectiveAPIKeys(c Config) []string {
	if keys := cleanAPIKeys(c.APIKeys); len(keys) > 0 {
		return keys
	}
	return cleanAPIKeys([]string{c.APIKey})
}

// firstAPIKey returns the scalar APIKey view of a ring ("" when empty).
func firstAPIKey(keys []string) string {
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

// envAPIKeys resolves a provider keyring from the environment: the plural
// variable (comma/newline-separated list) wins as the complete ring; the
// singular variable is used only when the plural yields no key.
func envAPIKeys(pluralEnv, singularEnv string) []string {
	if keys := cleanAPIKeys([]string{os.Getenv(pluralEnv)}); len(keys) > 0 {
		return keys
	}
	return cleanAPIKeys([]string{os.Getenv(singularEnv)})
}

// keyFailureKind classifies a response for rotation purposes.
type keyFailureKind int

const (
	keyPassThrough      keyFailureKind = iota // return untouched, no state change
	keySuccess                                // 2xx: clear the key's failure state
	keyQuotaFailure                           // 402 (quota-normalized) or raw quota 429
	keyAuthFailure                            // 401/403: key treated as invalid
	keyRateLimitFailure                       // ordinary 429: cool down, return for SDK backoff
)

// keyState is the per-key rotation state, guarded by keyRingTransport.mu.
type keyState struct {
	cooldownUntil time.Time
	failCount     int
	lastUsed      time.Time
	// probing is claimed (under mu) by the single caller allowed to try a
	// cooling key as a half-open probe, so parallel workers do not herd
	// onto the same cooling key after a restart or rebuild.
	probing bool
	// id is the DB keyring row id (0 for env/legacy keys).
	id int64
}

// The rotation-retry budget across layered retries lives in llmpool
// (llmpool.WithKeyAttemptBudget / ConsumeKeyAttempt): the pool installs
// it, this transport spends it. It lives there because llmpool must not
// import agent (agent's tests import llmpool, which would cycle).

// keyRingTransport rotates API keys per request. It must be used as a
// pointer (it contains a mutex and an atomic counter) and is only installed
// when the ring holds more than one key.
type keyRingTransport struct {
	base   http.RoundTripper
	keys   []string
	format llm.Format // wire format deciding the auth header

	mu      sync.Mutex
	states  []keyState // indexed like keys; lazily (re)built under mu
	counter atomic.Uint64
	now     func() time.Time // nil = time.Now; injected by tests

	// onFailure/onSuccess persist rotation outcomes to the DB keyring
	// (async best-effort; nil for env/legacy rings).
	onFailure func(id int64, until time.Time)
	onSuccess func(id int64)
}

// seedKeyMeta hydrates per-key identity and persisted rotation state from
// the DB keyring. Each slice applies only when its length matches the
// cleaned ring, so a deduped/short ring simply starts unseeded.
func (t *keyRingTransport) seedKeyMeta(ids []int64, cooldowns []time.Time, failCounts []int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureStatesLocked()
	if len(ids) == len(t.keys) {
		for i, id := range ids {
			t.states[i].id = id
		}
	}
	if len(cooldowns) == len(t.keys) {
		for i, u := range cooldowns {
			t.states[i].cooldownUntil = u
		}
	}
	if len(failCounts) == len(t.keys) {
		for i, n := range failCounts {
			if n > 0 {
				t.states[i].failCount = n
			}
		}
	}
}

func newKeyRingTransport(base http.RoundTripper, keys []string, format llm.Format) *keyRingTransport {
	cleaned := cleanAPIKeys(keys)
	return &keyRingTransport{
		base:   base,
		keys:   cleaned,
		format: format,
		states: make([]keyState, len(cleaned)),
	}
}

func (t *keyRingTransport) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// active reports whether rotation should engage. Anything but a multi-key
// standard-format ring is a pure pass-through, keeping single-key requests
// on the exact pre-existing path.
func (t *keyRingTransport) active() bool {
	return t != nil && t.base != nil && len(t.keys) > 1 && t.format != FormatBedrockGateway
}

func (t *keyRingTransport) ensureStatesLocked() {
	if len(t.states) == len(t.keys) {
		return
	}
	states := make([]keyState, len(t.keys))
	copy(states, t.states)
	t.states = states
}

// pick returns the next key index to try: round-robin from the atomic
// counter, skipping excluded and cooling keys. When allowCooling is set
// (the first attempt of a RoundTrip) and every candidate is cooling, the
// earliest-expiring non-excluded key is returned instead of failing — the
// provider may have recovered, and a hard refusal would strand traffic.
func (t *keyRingTransport) pick(exclude map[int]bool, allowCooling bool) (int, bool) {
	n := len(t.keys)
	if n == 0 {
		return 0, false
	}
	now := t.clock()
	start := int((t.counter.Add(1) - 1) % uint64(n))

	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureStatesLocked()
	for i := 0; i < n; i++ {
		idx := (start + i) % n
		if exclude[idx] {
			continue
		}
		if !t.states[idx].cooldownUntil.After(now) {
			t.states[idx].lastUsed = now
			t.states[idx].probing = false // a live pick supersedes any stale probe claim
			return idx, true
		}
	}
	if !allowCooling {
		return 0, false
	}
	// Half-open probe: exactly one caller claims the earliest-expiring
	// cooling key; concurrent callers fall through to the next claimable
	// key rather than herding onto the same cooling key.
	best := -1
	for idx := range t.keys {
		if exclude[idx] || t.states[idx].probing {
			continue
		}
		if best == -1 || t.states[idx].cooldownUntil.Before(t.states[best].cooldownUntil) {
			best = idx
		}
	}
	if best == -1 {
		// Every cooling key already has a probe in flight: reuse the
		// earliest-expiring anyway (a refusal would strand traffic).
		for idx := range t.keys {
			if exclude[idx] {
				continue
			}
			if best == -1 || t.states[idx].cooldownUntil.Before(t.states[best].cooldownUntil) {
				best = idx
			}
		}
	}
	if best == -1 {
		return 0, false
	}
	t.states[best].probing = true
	t.states[best].lastUsed = now
	return best, true
}

// markFailure records a failed attempt against idx and returns the cooldown
// applied. failCount grows monotonically until a success clears it, which
// drives the quota ladder.
// clearProbing releases a half-open probe claim without recording an
// outcome (transport errors and pass-through responses that neither
// succeed nor fail the key).
func (t *keyRingTransport) clearProbing(idx int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureStatesLocked()
	if idx >= 0 && idx < len(t.states) {
		t.states[idx].probing = false
	}
}

func (t *keyRingTransport) markFailure(idx int, kind keyFailureKind, retryAfter string) time.Duration {
	now := t.clock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureStatesLocked()
	if idx < 0 || idx >= len(t.states) {
		return 0
	}
	st := &t.states[idx]
	st.failCount++
	st.lastUsed = now
	st.probing = false
	d := t.cooldownDuration(kind, retryAfter, st.failCount, now)
	st.cooldownUntil = now.Add(d)
	if st.id > 0 && t.onFailure != nil {
		id, until, cb := st.id, st.cooldownUntil, t.onFailure
		go cb(id, until)
	}
	return d
}

func (t *keyRingTransport) markSuccess(idx int) {
	now := t.clock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ensureStatesLocked()
	if idx < 0 || idx >= len(t.states) {
		return
	}
	wasFailing := t.states[idx].failCount > 0 || !t.states[idx].cooldownUntil.IsZero()
	t.states[idx].failCount = 0
	t.states[idx].cooldownUntil = time.Time{}
	t.states[idx].lastUsed = now
	t.states[idx].probing = false
	// Persist only on the failing→healthy transition: a write per
	// successful call would hammer the DB, and the guarded reset in
	// the callback makes ordering vs concurrent failures safe.
	if wasFailing {
		if id := t.states[idx].id; id > 0 && t.onSuccess != nil {
			go t.onSuccess(id)
		}
	}
}

func (t *keyRingTransport) cooldownDuration(kind keyFailureKind, retryAfter string, failCount int, now time.Time) time.Duration {
	switch kind {
	case keyAuthFailure:
		// Key-invalid: a fixed long cooldown regardless of Retry-After.
		return keyAuthCooldown
	case keyRateLimitFailure:
		if d, ok := parseRetryAfterHeader(retryAfter, now); ok {
			return clampKeyCooldown(d)
		}
		return keyRateLimitCooldown
	default: // quota
		if d, ok := parseRetryAfterHeader(retryAfter, now); ok {
			return clampKeyCooldown(d)
		}
		rung := failCount - 1
		if rung < 0 {
			rung = 0
		}
		if rung >= len(keyQuotaCooldownLadder) {
			rung = len(keyQuotaCooldownLadder) - 1
		}
		return keyQuotaCooldownLadder[rung]
	}
}

func clampKeyCooldown(d time.Duration) time.Duration {
	if d < keyCooldownMin {
		return keyCooldownMin
	}
	if d > keyCooldownMax {
		return keyCooldownMax
	}
	return d
}

// parseRetryAfterHeader parses a Retry-After header in either standard form
// (delta-seconds or HTTP-date) relative to now.
func parseRetryAfterHeader(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if when, err := http.ParseTime(v); err == nil {
		if d := when.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// applyKey rewrites the request's credential header for this format and
// drops the sibling credential header, so a stale first-key header can
// never shadow the rotated key on a gateway that accepts both.
func (t *keyRingTransport) applyKey(req *http.Request, key string) {
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if t.format == llm.FormatAnthropic {
		req.Header.Set("x-api-key", key)
		req.Header.Del("Authorization")
		return
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Del("x-api-key")
}

// cloneForKey clones req for one attempt: fresh body from GetBody when
// replayable (the common Norma case), and the auth header rewritten for
// key. The second result reports whether the body came from GetBody.
func (t *keyRingTransport) cloneForKey(req *http.Request, key string) (*http.Request, bool) {
	clone := req.Clone(req.Context())
	reset := false
	if req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			clone.Body = body
			reset = true
		}
	}
	t.applyKey(clone, key)
	return clone, reset
}

// classifyKeyResponse buckets a response for rotation. A 429 body is read
// (limited, mirroring quotaAwareTransport) and restored so an unretried
// response reaches the caller byte-identical in content; quota-classified
// 429 bodies are recognized here for the raw path, while in the wired
// stack the inner quota transport has already normalized them to 402.
func classifyKeyResponse(resp *http.Response) keyFailureKind {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return keySuccess
	case resp.StatusCode == http.StatusPaymentRequired:
		return keyQuotaFailure
	case resp.StatusCode == http.StatusUnauthorized:
		return keyAuthFailure
	case resp.StatusCode == http.StatusForbidden:
		// A 403 is only sometimes a dead key: gateways also use it for
		// WAF, geo and model-access denials, and quota-shaped denials.
		// Quota/rate wording demotes it to the rate-limit policy;
		// anything else keeps the long key-invalid cooldown.
		body := strings.ToLower(string(readLimitedBody(resp)))
		if IsQuotaExhaustedMessage(body) || strings.Contains(body, "rate limit") || strings.Contains(body, "rate_limit") || strings.Contains(body, "too many requests") {
			return keyRateLimitFailure
		}
		return keyAuthFailure
	case resp.StatusCode == http.StatusTooManyRequests:
		if IsQuotaExhaustedMessage(string(readLimitedBody(resp))) {
			return keyQuotaFailure
		}
		return keyRateLimitFailure
	default:
		return keyPassThrough
	}
}

// readLimitedBody reads at most keyErrorBodyLimit bytes, closes the body and
// replaces it with an in-memory copy — the same pattern quotaAwareTransport
// uses for 429s.
func readLimitedBody(resp *http.Response) []byte {
	if resp == nil || resp.Body == nil {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, keyErrorBodyLimit))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return body
}

func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.ReadAll(io.LimitReader(resp.Body, keyErrorBodyLimit))
	_ = resp.Body.Close()
}

func (t *keyRingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.active() || req == nil {
		return t.base.RoundTrip(req)
	}

	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	if req.GetBody != nil {
		// Probe once: a GetBody that errors mid-rotation must degrade to
		// single-attempt behavior, not to a lost request body.
		if probe, err := req.GetBody(); err != nil {
			replayable = false
		} else {
			_ = probe.Close()
		}
	}

	tried := make(map[int]bool, len(t.keys))
	idx, ok := t.pick(tried, true)
	if !ok { // unreachable while active (keys non-empty); stay a pass-through
		return t.base.RoundTrip(req)
	}
	originalBodyClosed := false

	for {
		tried[idx] = true
		clone, reset := t.cloneForKey(req, t.keys[idx])
		if reset && !originalBodyClosed && req.Body != nil && req.Body != http.NoBody {
			// The transport owns the incoming body; every attempt now
			// runs off its own GetBody reader, so close the original.
			_ = req.Body.Close()
			originalBodyClosed = true
		}
		resp, err := t.base.RoundTrip(clone)
		// Audit trail: record which ring key this attempt used (index
		// only, never key material) on the call's llmrec Capture.
		if capt := llmrec.CaptureFrom(req.Context()); capt != nil {
			capt.SetKeyIndex(idx)
		}
		if err != nil || resp == nil {
			t.clearProbing(idx)
			return resp, err
		}

		kind := classifyKeyResponse(resp)
		switch kind {
		case keySuccess:
			t.markSuccess(idx)
			return resp, nil
		case keyPassThrough:
			t.clearProbing(idx)
			return resp, nil
		case keyRateLimitFailure:
			// Ordinary 429: cool this key down, but return the response
			// so the SDK's backoff paces any retry. The next SDK attempt
			// re-enters the ring and picks a different healthy key.
			t.markFailure(idx, kind, resp.Header.Get("Retry-After"))
			return resp, nil
		}

		// Quota or auth failure: rotate within this RoundTrip when the
		// request can be replayed and an untried healthy key exists.
		// The next key is picked BEFORE the failed body is drained, so a
		// lost race against concurrent cooldowns can never strand the
		// last good response.
		cooldown := t.markFailure(idx, kind, resp.Header.Get("Retry-After"))
		var nextIdx int
		var hasNext bool
		if replayable {
			nextIdx, hasNext = t.pick(tried, false)
		}
		if hasNext {
			if !llmpool.ConsumeKeyAttempt(req.Context()) {
				hasNext = false // logical-call rotation budget spent: return this response
			}
		}
		if !hasNext {
			if kind == keyQuotaFailure && resp.StatusCode == http.StatusTooManyRequests {
				// Raw path only (the quota transport normally already
				// normalized): preserve the 402 failover signal.
				resp.StatusCode = http.StatusPaymentRequired
				resp.Status = "402 Payment Required"
			}
			return resp, nil
		}
		slog.Debug("llm keyring: rotating key after failure",
			"key_index", idx, "next_key_index", nextIdx,
			"status", resp.StatusCode, "cooldown", cooldown)
		drainAndClose(resp)
		idx = nextIdx
	}
}
