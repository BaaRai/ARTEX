package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const krQuotaBody = `{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}`

func krResponse(status int, body, retryAfter string) *http.Response {
	h := make(http.Header)
	if retryAfter != "" {
		h.Set("Retry-After", retryAfter)
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// krRingOverQuota builds the production stack shape: ring outside the quota
// transport, quota outside the stub base.
func krRingOverQuota(keys []string, format llm.Format, h func(*http.Request) (*http.Response, error)) *keyRingTransport {
	return newKeyRingTransport(quotaAwareTransport{base: roundTripperFunc(h)}, keys, format)
}

func krRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://example.invalid/v1/chat/completions", strings.NewReader(`{"ping":1}`))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func krState(t *testing.T, tr *keyRingTransport, idx int) keyState {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if idx < 0 || idx >= len(tr.states) {
		t.Fatalf("state index %d out of range (len=%d)", idx, len(tr.states))
	}
	return tr.states[idx]
}

type krAttempt struct {
	authorization string
	apiKey        string
	body          string
}

func krRecord(attempts *[]krAttempt, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	*attempts = append(*attempts, krAttempt{
		authorization: req.Header.Get("Authorization"),
		apiKey:        req.Header.Get("x-api-key"),
		body:          string(b),
	})
}

func TestKeyRingRotatesOnQuota429(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var attempts []krAttempt
	tr := krRingOverQuota([]string{"bad-key", "good-key"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
		krRecord(&attempts, req)
		if req.Header.Get("Authorization") == "Bearer bad-key" {
			return krResponse(http.StatusTooManyRequests, krQuotaBody, "120"), nil
		}
		return krResponse(http.StatusOK, "ok", ""), nil
	})
	tr.now = func() time.Time { return now }

	req := krRequest(t)
	req.Header.Set("Authorization", "Bearer bad-key") // what the SDK sets from the first key
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want rotation to the healthy key", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != "ok" {
		t.Fatalf("body=%q, want ok", got)
	}
	if len(attempts) != 2 {
		t.Fatalf("attempts=%d, want 2 (quota fail, then rotated)", len(attempts))
	}
	if attempts[0].authorization != "Bearer bad-key" || attempts[1].authorization != "Bearer good-key" {
		t.Fatalf("attempts auth=%q,%q want bad-key then good-key", attempts[0].authorization, attempts[1].authorization)
	}
	if attempts[0].body != `{"ping":1}` || attempts[1].body != `{"ping":1}` {
		t.Fatalf("body not replayed identically: %q / %q", attempts[0].body, attempts[1].body)
	}
	st0 := krState(t, tr, 0)
	if st0.failCount != 1 || !st0.cooldownUntil.Equal(now.Add(120*time.Second)) {
		t.Fatalf("bad key state=%+v, want failCount=1 cooldown=+120s (Retry-After)", st0)
	}
	if st1 := krState(t, tr, 1); st1.failCount != 0 || !st1.cooldownUntil.IsZero() {
		t.Fatalf("good key state=%+v, want untouched", st1)
	}
}

func TestKeyRingHeaderRewritePerFormat(t *testing.T) {
	t.Run("anthropic x-api-key", func(t *testing.T) {
		var attempts []krAttempt
		tr := krRingOverQuota([]string{"bad-anth", "good-anth"}, llm.FormatAnthropic, func(req *http.Request) (*http.Response, error) {
			krRecord(&attempts, req)
			if req.Header.Get("x-api-key") == "bad-anth" {
				return krResponse(http.StatusTooManyRequests, krQuotaBody, ""), nil
			}
			return krResponse(http.StatusOK, "ok", ""), nil
		})
		req := krRequest(t)
		req.Header.Set("x-api-key", "bad-anth")
		req.Header.Set("Authorization", "Bearer stray-first-key")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(attempts) != 2 {
			t.Fatalf("status=%d attempts=%d, want 200 after rotation in 2 attempts", resp.StatusCode, len(attempts))
		}
		for i, a := range attempts {
			if a.authorization != "" {
				t.Fatalf("attempt %d carried Authorization %q, want none on anthropic format", i, a.authorization)
			}
		}
		if attempts[0].apiKey != "bad-anth" || attempts[1].apiKey != "good-anth" {
			t.Fatalf("x-api-key sequence=%q,%q want bad-anth,good-anth", attempts[0].apiKey, attempts[1].apiKey)
		}
	})

	t.Run("openai bearer", func(t *testing.T) {
		var attempts []krAttempt
		tr := krRingOverQuota([]string{"bad-oai", "good-oai"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
			krRecord(&attempts, req)
			if req.Header.Get("Authorization") == "Bearer bad-oai" {
				return krResponse(http.StatusTooManyRequests, krQuotaBody, ""), nil
			}
			return krResponse(http.StatusOK, "ok", ""), nil
		})
		req := krRequest(t)
		req.Header.Set("Authorization", "Bearer bad-oai")
		req.Header.Set("x-api-key", "stray-first-key")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(attempts) != 2 {
			t.Fatalf("status=%d attempts=%d, want 200 after rotation in 2 attempts", resp.StatusCode, len(attempts))
		}
		for i, a := range attempts {
			if a.apiKey != "" {
				t.Fatalf("attempt %d carried x-api-key %q, want none on openai format", i, a.apiKey)
			}
		}
		if attempts[0].authorization != "Bearer bad-oai" || attempts[1].authorization != "Bearer good-oai" {
			t.Fatalf("Authorization sequence=%q,%q want bad-oai,good-oai", attempts[0].authorization, attempts[1].authorization)
		}
	})
}

func TestKeyRingCooldownSkipAndEarliestExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tr := newKeyRingTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return krResponse(http.StatusOK, "ok", ""), nil
	}), []string{"k0", "k1", "k2"}, llm.FormatOpenAI)
	tr.now = func() time.Time { return now }

	tr.markFailure(0, keyQuotaFailure, "") // ladder rung 1: +1m
	idx, ok := tr.pick(nil, true)
	if !ok || idx == 0 {
		t.Fatalf("pick=%d ok=%v, want a non-cooling key (not 0)", idx, ok)
	}

	// All cooling: earliest expiry wins regardless of round-robin start.
	tr.markFailure(1, keyQuotaFailure, "300") // +5m
	tr.markFailure(2, keyQuotaFailure, "30")  // +30s (earliest)
	idx, ok = tr.pick(nil, true)
	if !ok || idx != 2 {
		t.Fatalf("all-cooling pick=%d ok=%v, want earliest-expiring key 2", idx, ok)
	}
	// Healthy-only picks refuse while everything is cooling.
	if _, ok := tr.pick(map[int]bool{0: true, 1: true, 2: true}, false); ok {
		t.Fatal("healthy-only pick with all keys excluded must fail")
	}

	// After key2's cooldown lapses it is the only healthy key.
	now = now.Add(31 * time.Second)
	idx, ok = tr.pick(nil, false)
	if !ok || idx != 2 {
		t.Fatalf("post-expiry pick=%d ok=%v, want recovered key 2", idx, ok)
	}

	// Success clears failure state.
	tr.markSuccess(0)
	if st := krState(t, tr, 0); st.failCount != 0 || !st.cooldownUntil.IsZero() {
		t.Fatalf("state after success=%+v, want cleared", st)
	}
}

func TestKeyRingSingleKeyUnchanged(t *testing.T) {
	tr := krRingOverQuota([]string{"only-key"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if req.Header.Get("Authorization") != "Bearer orig-single" {
			t.Errorf("single-key request header rewritten to %q", req.Header.Get("Authorization"))
		}
		if string(b) != `{"ping":1}` {
			t.Errorf("single-key request body altered to %q", b)
		}
		return krResponse(http.StatusTooManyRequests, krQuotaBody, ""), nil
	})
	if tr.active() {
		t.Fatal("one-key ring must be inactive (pure pass-through)")
	}
	req := krRequest(t)
	req.Header.Set("Authorization", "Bearer orig-single")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// Quota normalization still applies exactly as before rotation existed.
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("status=%d, want 402 quota normalization", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != krQuotaBody {
		t.Fatalf("body=%q, want the original quota body", got)
	}
	if rng := effectiveAPIKeys(Config{APIKey: "only-key"}); len(rng) != 1 || rng[0] != "only-key" {
		t.Fatalf("effectiveAPIKeys=%v, want [only-key]", rng)
	}
}

func TestKeyRingAuthFailureRotatesWithLongCooldown(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			var attempts []krAttempt
			tr := krRingOverQuota([]string{"dead-key", "live-key"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
				krRecord(&attempts, req)
				if req.Header.Get("Authorization") == "Bearer dead-key" {
					// Even a short Retry-After must not shorten the auth cooldown.
					return krResponse(status, `{"message":"invalid api key"}`, "5"), nil
				}
				return krResponse(http.StatusOK, "ok", ""), nil
			})
			tr.now = func() time.Time { return now }
			req := krRequest(t)
			req.Header.Set("Authorization", "Bearer dead-key")
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(attempts) != 2 {
				t.Fatalf("status=%d attempts=%d, want rotation to live key", resp.StatusCode, len(attempts))
			}
			if st := krState(t, tr, 0); !st.cooldownUntil.Equal(now.Add(keyAuthCooldown)) {
				t.Fatalf("auth cooldownUntil=%v, want +%v (key-invalid)", st.cooldownUntil.Sub(now), keyAuthCooldown)
			}
		})
	}
}

func TestKeyRingAllQuotaKeysReturnNormalized402(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var attempts []krAttempt
	tr := krRingOverQuota([]string{"q1", "q2"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
		krRecord(&attempts, req)
		return krResponse(http.StatusTooManyRequests, krQuotaBody, ""), nil
	})
	tr.now = func() time.Time { return now }
	req := krRequest(t)
	req.Header.Set("Authorization", "Bearer q1")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if len(attempts) != 2 {
		t.Fatalf("attempts=%d, want each of the 2 keys tried once", len(attempts))
	}
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("status=%d, want quota-normalized 402 for llmpool failover", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != krQuotaBody {
		t.Fatalf("final body=%q, want last quota body preserved", got)
	}
	for i := range []string{"q1", "q2"} {
		if st := krState(t, tr, i); st.failCount != 1 || !st.cooldownUntil.Equal(now.Add(time.Minute)) {
			t.Fatalf("key %d state=%+v, want first-rung +1m cooldown", i, st)
		}
	}
}

func TestKeyRingNonReplayableBodyDoesNotRotate(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	newNonReplayable := func(t *testing.T) *http.Request {
		req := krRequest(t)
		req.GetBody = nil // body can be consumed once only
		return req
	}
	handler := func(attempts *[]krAttempt) func(*http.Request) (*http.Response, error) {
		return func(req *http.Request) (*http.Response, error) {
			krRecord(attempts, req)
			return krResponse(http.StatusTooManyRequests, krQuotaBody, ""), nil
		}
	}

	t.Run("over quota transport", func(t *testing.T) {
		var attempts []krAttempt
		tr := krRingOverQuota([]string{"bad", "good"}, llm.FormatOpenAI, handler(&attempts))
		tr.now = func() time.Time { return now }
		req := newNonReplayable(t)
		req.Header.Set("Authorization", "Bearer bad")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if len(attempts) != 1 {
			t.Fatalf("attempts=%d, want 1 (non-replayable body must not be retried)", len(attempts))
		}
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("status=%d, want 402", resp.StatusCode)
		}
		got, _ := io.ReadAll(resp.Body)
		if string(got) != krQuotaBody {
			t.Fatalf("body=%q, want quota body intact", got)
		}
		if st := krState(t, tr, 0); st.failCount != 1 {
			t.Fatalf("failed key must still be marked cooling, state=%+v", st)
		}
	})

	t.Run("raw 429 without quota transport", func(t *testing.T) {
		var attempts []krAttempt
		tr := newKeyRingTransport(roundTripperFunc(handler(&attempts)), []string{"bad", "good"}, llm.FormatOpenAI)
		tr.now = func() time.Time { return now }
		req := newNonReplayable(t)
		req.Header.Set("Authorization", "Bearer bad")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if len(attempts) != 1 {
			t.Fatalf("attempts=%d, want 1", len(attempts))
		}
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("status=%d, want raw quota 429 normalized to 402", resp.StatusCode)
		}
		got, _ := io.ReadAll(resp.Body)
		if string(got) != krQuotaBody {
			t.Fatalf("body=%q, want quota body restored after classification read", got)
		}
	})
}

func TestKeyRingOrdinary429ReturnsForSDKBackoff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	const ordinary = `{"message":"rate limit exceeded, too many requests"}`
	var attempts []krAttempt
	tr := krRingOverQuota([]string{"busy", "free"}, llm.FormatOpenAI, func(req *http.Request) (*http.Response, error) {
		krRecord(&attempts, req)
		if req.Header.Get("Authorization") == "Bearer busy" {
			return krResponse(http.StatusTooManyRequests, ordinary, "45"), nil
		}
		return krResponse(http.StatusOK, "ok", ""), nil
	})
	tr.now = func() time.Time { return now }
	req := krRequest(t)
	req.Header.Set("Authorization", "Bearer busy")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// No in-RoundTrip rotation for ordinary rate limits: the SDK's backoff
	// paces the retry, and its next attempt re-picks a healthy key.
	if len(attempts) != 1 || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("attempts=%d status=%d, want 1 attempt returning the ordinary 429", len(attempts), resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != ordinary {
		t.Fatalf("body=%q, want ordinary 429 body intact", got)
	}
	if st := krState(t, tr, 0); !st.cooldownUntil.Equal(now.Add(45 * time.Second)) {
		t.Fatalf("cooldown=%v, want Retry-After +45s", st.cooldownUntil.Sub(now))
	}
}

func TestKeyRingQuotaCooldownLadderAndRetryAfter(t *testing.T) {
	tr := newKeyRingTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return krResponse(http.StatusOK, "ok", ""), nil
	}), []string{"a", "b"}, llm.FormatOpenAI)
	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }

	for i, want := range []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 30 * time.Minute} {
		if got := tr.markFailure(0, keyQuotaFailure, ""); got != want {
			t.Fatalf("quota failure %d cooldown=%v, want %v", i+1, got, want)
		}
	}
	if got := tr.markFailure(0, keyQuotaFailure, "3600"); got != keyCooldownMax {
		t.Fatalf("Retry-After 3600 cooldown=%v, want clamped %v", got, keyCooldownMax)
	}
	if got := tr.markFailure(0, keyQuotaFailure, "2"); got != 2*time.Second {
		t.Fatalf("Retry-After 2 cooldown=%v, want 2s", got)
	}
	if got := tr.markFailure(1, keyRateLimitFailure, ""); got != keyRateLimitCooldown {
		t.Fatalf("ordinary 429 default cooldown=%v, want %v", got, keyRateLimitCooldown)
	}
	if got := tr.markFailure(1, keyAuthFailure, "5"); got != keyAuthCooldown {
		t.Fatalf("auth cooldown=%v, want fixed %v", got, keyAuthCooldown)
	}
}

func TestKeyRingBedrockGatewayExcluded(t *testing.T) {
	tr := newKeyRingTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return krResponse(http.StatusOK, "ok", ""), nil
	}), []string{"t1", "t2"}, FormatBedrockGateway)
	if tr.active() {
		t.Fatal("bedrock-gateway must never engage the rotation transport (it sets its own token)")
	}
}

func TestConfigFromEffectiveAPIKeys(t *testing.T) {
	c := ConfigFrom("openai", "m", "https://gw.example/v1", " k1, k2\nk3 ,k1,, \r\nk4\t", "")
	want := []string{"k1", "k2", "k3", "k4"}
	if len(c.APIKeys) != len(want) {
		t.Fatalf("APIKeys=%v, want %v", c.APIKeys, want)
	}
	for i := range want {
		if c.APIKeys[i] != want[i] {
			t.Fatalf("APIKeys=%v, want %v", c.APIKeys, want)
		}
	}
	if c.APIKey != "k1" {
		t.Fatalf("APIKey=%q, want first key k1", c.APIKey)
	}
	if got := effectiveAPIKeys(c); len(got) != len(want) || got[0] != "k1" || got[3] != "k4" {
		t.Fatalf("effectiveAPIKeys=%v, want %v", got, want)
	}

	single := ConfigFrom("anthropic", "m", "https://x.example", " k1 \n", "")
	if single.APIKey != "k1" || len(single.APIKeys) != 1 || single.APIKeys[0] != "k1" {
		t.Fatalf("single key: APIKey=%q APIKeys=%v, want k1/[k1]", single.APIKey, single.APIKeys)
	}
	if got := effectiveAPIKeys(Config{APIKey: "legacy"}); len(got) != 1 || got[0] != "legacy" {
		t.Fatalf("legacy fallback=%v, want [legacy]", got)
	}
	if got := effectiveAPIKeys(Config{APIKeys: []string{" b ", "a", "b", "", " a "}}); len(got) != 2 || got[0] != "b" || got[1] != "a" {
		t.Fatalf("APIKeys cleaning=%v, want [b a]", got)
	}
	if got := effectiveAPIKeys(Config{APIKeys: []string{"", " , "}, APIKey: "fallback"}); len(got) != 1 || got[0] != "fallback" {
		t.Fatalf("all-blank APIKeys must fall back to APIKey, got %v", got)
	}
	if got := effectiveAPIKeys(Config{APIKey: " x1,x2 "}); len(got) != 2 || got[0] != "x1" || got[1] != "x2" {
		t.Fatalf("hand-built composite APIKey=%v, want [x1 x2]", got)
	}
	if got := effectiveAPIKeys(Config{}); len(got) != 0 {
		t.Fatalf("empty config ring=%v, want empty", got)
	}
}

func TestConfigFromNVIDIAAndOpenRouterPresets(t *testing.T) {
	for _, prov := range []string{"nvidia", "nim", "NVIDIA", " Nim "} {
		c := ConfigFrom(prov, "meta/llama-3.1-8b-instruct", "", "nv-key", "")
		if c.Format != llm.FormatOpenAI {
			t.Fatalf("%q: format=%v, want FormatOpenAI", prov, c.Format)
		}
		if c.BaseURL != NVIDIAAPIBaseURL {
			t.Fatalf("%q: base=%q, want hosted NIM %q", prov, c.BaseURL, NVIDIAAPIBaseURL)
		}
		if c.Model != "meta/llama-3.1-8b-instruct" {
			t.Fatalf("%q: model=%q must be preserved", prov, c.Model)
		}
		if c.Provider() != "openai" {
			t.Fatalf("%q: Provider()=%q, want openai (wire format)", prov, c.Provider())
		}
		if _, err := c.NewProvider(); err != nil {
			t.Fatalf("%q: NewProvider: %v", prov, err)
		}
	}

	selfHosted := ConfigFrom("nvidia", "m", "http://localhost:8000/v1/chat/completions", "k", "")
	if selfHosted.BaseURL != "http://localhost:8000/v1" {
		t.Fatalf("self-hosted NIM base=%q, want http://localhost:8000/v1 (explicit base kept, endpoint stripped)", selfHosted.BaseURL)
	}
	hostedFull := ConfigFrom("nim", "m", "https://integrate.api.nvidia.com/v1/chat/completions", "k", "")
	if hostedFull.BaseURL != NVIDIAAPIBaseURL {
		t.Fatalf("hosted full-endpoint base=%q, want %q", hostedFull.BaseURL, NVIDIAAPIBaseURL)
	}

	or := ConfigFrom("openrouter", "m", "", "or-key", "")
	if or.Format != llm.FormatOpenAI || or.BaseURL != OpenRouterAPIBaseURL {
		t.Fatalf("openrouter preset: format=%v base=%q, want OpenAI/%q", or.Format, or.BaseURL, OpenRouterAPIBaseURL)
	}
	orExplicit := ConfigFrom("openrouter", "m", "https://gw.example/v1", "or-key", "")
	if orExplicit.BaseURL != "https://gw.example/v1" {
		t.Fatalf("openrouter explicit base=%q, want kept", orExplicit.BaseURL)
	}
}

func krClearLLMEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"ARTEX_LLM_PROVIDER", "ARTEX_LLM_BASE_URL", "ARTEX_LLM_MODEL", "ARTEX_LLM_PROXY", "ARTEX_LLM_API_KEY",
		"ANTHROPIC_API_KEY", "ANTHROPIC_API_KEYS", "OPENAI_API_KEY", "OPENAI_API_KEYS",
		"NVIDIA_API_KEY", "NVIDIA_API_KEYS", "OPENROUTER_API_KEY", "OPENROUTER_API_KEYS",
	} {
		t.Setenv(name, "")
	}
}

func TestFromEnvPluralKeysAndNVIDIA(t *testing.T) {
	// Plural takes precedence as the complete anthropic ring.
	krClearLLMEnv(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic")
	t.Setenv("ANTHROPIC_API_KEY", "a-singular")
	t.Setenv("ANTHROPIC_API_KEYS", "a1, a2\n a1")
	c, ok := FromEnv()
	if !ok || len(c.APIKeys) != 2 || c.APIKeys[0] != "a1" || c.APIKeys[1] != "a2" || c.APIKey != "a1" {
		t.Fatalf("plural anthropic: ok=%v APIKey=%q APIKeys=%v", ok, c.APIKey, c.APIKeys)
	}

	// Singular-only behavior is unchanged.
	krClearLLMEnv(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic")
	t.Setenv("ANTHROPIC_API_KEY", "a1")
	c, ok = FromEnv()
	if !ok || c.APIKey != "a1" || len(c.APIKeys) != 1 || c.APIKeys[0] != "a1" {
		t.Fatalf("singular anthropic: ok=%v APIKey=%q APIKeys=%v", ok, c.APIKey, c.APIKeys)
	}

	// Plural openai keys work for the responses format too.
	krClearLLMEnv(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "openai-responses")
	t.Setenv("OPENAI_API_KEYS", "o1\no2")
	c, ok = FromEnv()
	if !ok || c.Format != llm.FormatOpenAIResponses || len(c.APIKeys) != 2 || c.APIKey != "o1" {
		t.Fatalf("plural openai: ok=%v format=%v APIKey=%q APIKeys=%v", ok, c.Format, c.APIKey, c.APIKeys)
	}

	// Inference: plural openai keys imply openai when no provider is set.
	krClearLLMEnv(t)
	t.Setenv("OPENAI_API_KEYS", "o1,o2")
	c, ok = FromEnv()
	if !ok || c.Format != llm.FormatOpenAI || len(c.APIKeys) != 2 {
		t.Fatalf("inferred openai: ok=%v format=%v APIKeys=%v", ok, c.Format, c.APIKeys)
	}

	// Inference precedence anthropic > openai is preserved.
	krClearLLMEnv(t)
	t.Setenv("ANTHROPIC_API_KEYS", "a1")
	t.Setenv("OPENAI_API_KEYS", "o1")
	c, ok = FromEnv()
	if !ok || c.Format != llm.FormatAnthropic {
		t.Fatalf("inference precedence: ok=%v format=%v, want anthropic", ok, c.Format)
	}

	// NVIDIA plural keys infer the nvidia preset with the hosted default base.
	krClearLLMEnv(t)
	t.Setenv("NVIDIA_API_KEYS", "n1,n2")
	c, ok = FromEnv()
	if !ok || c.Format != llm.FormatOpenAI || c.BaseURL != NVIDIAAPIBaseURL || len(c.APIKeys) != 2 || c.APIKey != "n1" {
		t.Fatalf("inferred nvidia: ok=%v format=%v base=%q APIKey=%q APIKeys=%v", ok, c.Format, c.BaseURL, c.APIKey, c.APIKeys)
	}

	// Self-hosted NIM via explicit env provider + base URL keeps its base.
	krClearLLMEnv(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "nim")
	t.Setenv("NVIDIA_API_KEY", "n1")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://nim.local:8000/v1")
	t.Setenv("ARTEX_LLM_MODEL", "meta/llama-3.1-8b-instruct")
	c, ok = FromEnv()
	if !ok || c.BaseURL != "http://nim.local:8000/v1" || c.APIKey != "n1" || c.Model != "meta/llama-3.1-8b-instruct" {
		t.Fatalf("self-hosted nim: ok=%v base=%q APIKey=%q model=%q", ok, c.BaseURL, c.APIKey, c.Model)
	}

	// Explicit anthropic with no anthropic key still fails closed, even
	// when openai keys exist (no cross-provider inheritance).
	krClearLLMEnv(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic")
	t.Setenv("OPENAI_API_KEY", "o1")
	if _, ok := FromEnv(); ok {
		t.Fatal("anthropic provider must not inherit the openai key")
	}
}

// End-to-end through a real norma provider: the first ring key is quota-
// exhausted, the ring rotates inside the same logical request, and the
// streamer only ever sees the healthy key's SSE.
func TestProviderMultiKeyRotatesEndToEnd(t *testing.T) {
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":11,"output_tokens":1}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Header.Get("x-api-key"))
		mu.Unlock()
		if r.Header.Get("x-api-key") == "bad-key" {
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, krQuotaBody)
			return
		}
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := Config{
		Format:  llm.FormatAnthropic,
		BaseURL: srv.URL,
		APIKey:  "bad-key",
		APIKeys: []string{"bad-key", "good-key"},
		Model:   "claude-test",
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	var text strings.Builder
	for ev, err := range prov.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if err != nil {
			t.Fatalf("stream after rotation: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
		}
	}
	if text.String() != "hello" {
		t.Fatalf("stream text=%q, want hello from the healthy key", text.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "bad-key" || seen[1] != "good-key" {
		t.Fatalf("server saw x-api-key sequence %v, want [bad-key good-key]", seen)
	}
}
