package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestIsQuotaExhaustedMessage(t *testing.T) {
	t.Parallel()
	positive := []string{
		`{"error":{"code":"insufficient_quota"}}`,
		`RESOURCE_EXHAUSTED`,
		`You exceeded your current quota, please check your plan and billing details.`,
		`billing_not_active`,
		`credit balance is too low`,
		`insufficient funds, please top up`,
		`Your daily usage quota has been exhausted.`,
	}
	for _, message := range positive {
		if !IsQuotaExhaustedMessage(message) {
			t.Errorf("expected quota classification for %q", message)
		}
	}

	negative := []string{
		`status 429: rate limit exceeded`,
		`model_cooldown: all credentials for this model are cooling down`,
		`RESOURCE_EXHAUSTED: rate limit exceeded`,
		`too many requests per minute`,
		`quota exceeded for quota metric GenerateRequestsPerMinutePerProjectPerBaseModel`,
		`RESOURCE_EXHAUSTED: TPM quota exceeded`,
		`tokens per minute quota exceeded`,
		`rate_limit_exceeded: requests per second`,
		`status 401: invalid api key`,
		`status 401: insufficient_quota`,
		`HTTP 403: billing_hard_limit_reached`,
		`status 500: internal server error`,
		`status=503: insufficient_quota`,
		`context length exceeded`,
	}
	for _, message := range negative {
		if IsQuotaExhaustedMessage(message) {
			t.Errorf("unexpected quota classification for %q", message)
		}
	}
}

func TestQuotaAwareTransportOnlyNormalizesExplicitQuota429(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
	}{
		{name: "quota", status: http.StatusTooManyRequests, body: `{"code":"insufficient_quota"}`, wantStatus: http.StatusPaymentRequired},
		{name: "ordinary rate limit", status: http.StatusTooManyRequests, body: `{"message":"rate limit exceeded"}`, wantStatus: http.StatusTooManyRequests},
		{name: "server error", status: http.StatusInternalServerError, body: `insufficient_quota`, wantStatus: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.status,
					Status:     http.StatusText(tt.status),
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Header:     make(http.Header),
				}, nil
			})}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.invalid", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tt.wantStatus)
			}
			gotBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotBody) != tt.body {
				t.Fatalf("body=%q, want %q", gotBody, tt.body)
			}
		})
	}
}

func TestProviderDoesNotRetryExplicitQuota429(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}`)
	}))
	defer upstream.Close()

	provider, err := ConfigFrom("openai", "test-model", upstream.URL, "test-key", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamErr error
	for _, err := range provider.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if err != nil {
			streamErr = err
		}
	}
	if streamErr == nil || !IsQuotaExhaustedMessage(streamErr.Error()) {
		t.Fatalf("expected explicit quota error, got %v", streamErr)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("explicit quota request retried %d times, want exactly one request", got)
	}
}

func gateTestRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://example.invalid/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func gateTestResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

// The gate serializes requests under the concurrency cap and spaces their
// starts by the configured minimum interval, queueing instead of failing.
func TestProviderGateSerializesAndSpacesStarts(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var starts []time.Time
	var inFlight, maxInFlight atomic.Int32
	transport := quotaAwareTransport{
		gate: newProviderGate(1, 60*time.Millisecond),
		base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			cur := inFlight.Add(1)
			for {
				if old := maxInFlight.Load(); cur <= old || maxInFlight.CompareAndSwap(old, cur) {
					break
				}
			}
			mu.Lock()
			starts = append(starts, time.Now())
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			inFlight.Add(-1)
			return gateTestResponse(http.StatusOK, "ok"), nil
		}),
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := transport.RoundTrip(gateTestRequest(t))
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max in flight=%d, want 1", got)
	}
	if len(starts) != 3 {
		t.Fatalf("starts=%d, want 3", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 50*time.Millisecond {
			t.Fatalf("start gap %d=%v, want >= ~60ms spacing", i, gap)
		}
	}
}

// A gate slot is held until the response body is consumed, so streaming
// generation counts as in flight, not just response headers.
func TestProviderGateHoldsSlotUntilBodyConsumed(t *testing.T) {
	t.Parallel()
	transport := quotaAwareTransport{
		gate: newProviderGate(1, 0),
		base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return gateTestResponse(http.StatusOK, "streaming"), nil
		}),
	}
	first, err := transport.RoundTrip(gateTestRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		resp, err := transport.RoundTrip(gateTestRequest(t))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("second request completed (err=%v) while first body was unconsumed", err)
	case <-time.After(80 * time.Millisecond):
	}
	_, _ = io.ReadAll(first.Body)
	_ = first.Body.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second request did not proceed after first body was consumed")
	}
}

// With retries opted in, 429s and rate-limit/cooldown 403s are retried with
// the request body replayed; auth 403s and explicit quota exhaustion are not.
func TestQuotaAwareTransportRetriesRateLimitRejections(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		body       string
		wantCalls  int
		wantStatus int
	}{
		{name: "429 rate limit", status: http.StatusTooManyRequests, body: `{"message":"rate limit exceeded"}`, wantCalls: 2, wantStatus: http.StatusOK},
		{name: "403 cooldown", status: http.StatusForbidden, body: `{"message":"cooldown: wait 7 seconds between messages"}`, wantCalls: 2, wantStatus: http.StatusOK},
		{name: "403 auth", status: http.StatusForbidden, body: `{"message":"invalid api key"}`, wantCalls: 1, wantStatus: http.StatusForbidden},
		{name: "429 quota exhausted", status: http.StatusTooManyRequests, body: `{"code":"insufficient_quota"}`, wantCalls: 1, wantStatus: http.StatusPaymentRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			var bodiesMu sync.Mutex
			var bodies []string
			transport := quotaAwareTransport{
				rateLimitRetries: 2,
				rateLimitBackoff: time.Millisecond,
				base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
					raw, _ := io.ReadAll(req.Body)
					bodiesMu.Lock()
					bodies = append(bodies, string(raw))
					bodiesMu.Unlock()
					if calls.Add(1) == 1 {
						return gateTestResponse(tt.status, tt.body), nil
					}
					return gateTestResponse(http.StatusOK, "ok"), nil
				}),
			}
			resp, err := transport.RoundTrip(gateTestRequest(t))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if got := int(calls.Load()); got != tt.wantCalls {
				t.Fatalf("calls=%d, want %d", got, tt.wantCalls)
			}
			for i, body := range bodies {
				if body != `{}` {
					t.Fatalf("attempt %d body=%q, want replayed request body", i, body)
				}
			}
		})
	}
}

// Exhausted retries surface the last rate-limit response unchanged.
func TestQuotaAwareTransportRateLimitRetriesExhausted(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	transport := quotaAwareTransport{
		rateLimitRetries: 2,
		rateLimitBackoff: time.Millisecond,
		base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return gateTestResponse(http.StatusTooManyRequests, `{"message":"too many requests"}`), nil
		}),
	}
	resp, err := transport.RoundTrip(gateTestRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status=%d, want 429", resp.StatusCode)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls=%d, want 1 initial + 2 retries", got)
	}
}

// Backoff doubles per attempt, a longer Retry-After wins, and both are capped.
func TestRateLimitBackoffFor(t *testing.T) {
	t.Parallel()
	transport := quotaAwareTransport{rateLimitBackoff: time.Second}
	resp := gateTestResponse(http.StatusTooManyRequests, "")
	if got := transport.rateLimitBackoffFor(0, resp); got != time.Second {
		t.Fatalf("attempt 0 backoff=%v, want 1s", got)
	}
	if got := transport.rateLimitBackoffFor(2, resp); got != 4*time.Second {
		t.Fatalf("attempt 2 backoff=%v, want 4s", got)
	}
	resp.Header.Set("Retry-After", "30")
	if got := transport.rateLimitBackoffFor(0, resp); got != 30*time.Second {
		t.Fatalf("Retry-After backoff=%v, want 30s", got)
	}
	resp.Header.Set("Retry-After", "3600")
	if got := transport.rateLimitBackoffFor(0, resp); got != maxRateLimitBackoff {
		t.Fatalf("capped backoff=%v, want %v", got, maxRateLimitBackoff)
	}
}

// Gate settings resolve config-over-env, negative config disables, and the
// gate is shared per endpoint+key across separately built clients.
func TestProviderGateConfigResolutionAndSharing(t *testing.T) {
	t.Setenv("ARTEX_LLM_MAX_CONCURRENT_REQUESTS", "1")
	t.Setenv("ARTEX_LLM_MIN_REQUEST_INTERVAL", "5ms")
	t.Setenv("ARTEX_LLM_RATE_LIMIT_RETRIES", "3")
	t.Setenv("ARTEX_LLM_RATE_LIMIT_BACKOFF", "2ms")

	cfg := Config{BaseURL: "https://gate.example.invalid/v1", APIKey: "key-one"}
	client, err := cfg.quotaAwareHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	qt := client.Transport.(quotaAwareTransport)
	if qt.gate == nil || qt.gate.maxConcurrent != 1 || qt.gate.minInterval != 5*time.Millisecond {
		t.Fatalf("gate=%+v, want maxConcurrent=1 minInterval=5ms from env", qt.gate)
	}
	if qt.rateLimitRetries != 3 || qt.rateLimitBackoff != 2*time.Millisecond {
		t.Fatalf("retries=%d backoff=%v, want 3/2ms from env", qt.rateLimitRetries, qt.rateLimitBackoff)
	}

	again, err := cfg.quotaAwareHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if again.Transport.(quotaAwareTransport).gate != qt.gate {
		t.Fatal("same endpoint+key did not share one gate")
	}
	other := cfg
	other.APIKey = "key-two"
	otherClient, err := other.quotaAwareHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if otherClient.Transport.(quotaAwareTransport).gate == qt.gate {
		t.Fatal("different API key shared a gate")
	}

	disabled := cfg
	disabled.MaxConcurrentRequests = -1
	disabled.MinRequestInterval = -1
	disabled.RateLimitRetries = -1
	disabledClient, err := disabled.quotaAwareHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	dqt := disabledClient.Transport.(quotaAwareTransport)
	if dqt.gate != nil || dqt.rateLimitRetries != 0 {
		t.Fatalf("negative config did not disable gate/retries: gate=%v retries=%d", dqt.gate, dqt.rateLimitRetries)
	}
}

// Cancelled spacing waiters leave no reservation debt: after every waiter
// cancels, the next request spaces only from the last actual start, not
// from the cancelled reservations. (Oldest-first cancellation used to
// restore an already-cancelled reservation as lastStart.)
func TestProviderGateCancelledReservationsLeaveNoSpacingDebt(t *testing.T) {
	t.Parallel()
	gate := newProviderGate(0, 250*time.Millisecond)
	release, err := gate.acquire(context.Background()) // actual start at t0
	if err != nil {
		t.Fatal(err)
	}
	release()

	cancels := make([]context.CancelFunc, 0, 4)
	done := make(chan error, 4)
	for i := range 4 {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		go func() {
			_, err := gate.acquire(ctx)
			done <- err
		}()
		// Wait until this waiter has reserved, so reservations are ordered
		// oldest-first before any cancellation.
		deadline := time.Now().Add(2 * time.Second)
		for {
			gate.mu.Lock()
			reserved := len(gate.pending)
			gate.mu.Unlock()
			if reserved == i+1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiter %d never reserved (pending=%d)", i, reserved)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for _, cancel := range cancels { // oldest first
		cancel()
	}
	for range 4 {
		if err := <-done; err == nil {
			t.Fatal("cancelled waiter acquired the gate")
		}
	}

	start := time.Now()
	release, err = gate.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release()
	// Spacing from the t0 start only: at most ~250ms from t0. The debt bug
	// waited behind the cancelled reservations (~1s here).
	if waited := time.Since(start); waited > 450*time.Millisecond {
		t.Fatalf("next acquire waited %v behind cancelled reservations, want spacing from last actual start only", waited)
	}
}

// A rate-limit retry is a new request start: it waits out the minimum
// interval even when the backoff is shorter, and the next request spaces
// from the retry's start, not the first attempt's.
func TestQuotaAwareTransportRetryRespectsMinRequestInterval(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var starts []time.Time
	var calls atomic.Int32
	transport := quotaAwareTransport{
		gate:             newProviderGate(1, 120*time.Millisecond),
		rateLimitRetries: 2,
		rateLimitBackoff: 10 * time.Millisecond, // shorter than the interval
		base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			mu.Lock()
			starts = append(starts, time.Now())
			mu.Unlock()
			if calls.Add(1) == 1 {
				return gateTestResponse(http.StatusTooManyRequests, `{"message":"rate limit exceeded"}`), nil
			}
			return gateTestResponse(http.StatusOK, "ok"), nil
		}),
	}
	for range 2 { // first request retries once; second must space from the retry
		resp, err := transport.RoundTrip(gateTestRequest(t))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	if len(starts) != 3 {
		t.Fatalf("starts=%d, want 3 (attempt, retry, next request)", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 100*time.Millisecond {
			t.Fatalf("start gap %d=%v, want >= ~120ms spacing applied to retries too", i, gap)
		}
	}
}

// The gate identity keys on the resolved endpoint+key, not the raw base URL
// or format: equivalent configurations share one gate.
func TestGateIdentityUsesResolvedEndpointAndKey(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	same := [][2]Config{
		{ // empty base URL resolves to the public OpenAI endpoint
			{Format: llm.FormatOpenAI, APIKey: "k"},
			{Format: llm.FormatOpenAIResponses, BaseURL: "https://api.openai.com/v1/", APIKey: "k"},
		},
		{ // empty base URL resolves to the public Anthropic endpoint
			{Format: llm.FormatAnthropic, APIKey: "k"},
			{Format: llm.FormatAnthropic, BaseURL: "https://api.anthropic.com", APIKey: "k"},
		},
		{ // keyless Ollama resolves to the default endpoint + placeholder key
			{Format: FormatOllama},
			{Format: llm.FormatOpenAI, BaseURL: DefaultOllamaBaseURL, APIKey: ollamaPlaceholderKey},
		},
	}
	for i, pair := range same {
		if a, b := pair[0].gateIdentity(), pair[1].gateIdentity(); a != b {
			t.Errorf("pair %d: identities differ for same resolved endpoint+key", i)
		}
	}
	a := Config{Format: llm.FormatOpenAI, BaseURL: "https://api.openai.com/v1", APIKey: "k1"}
	b := a
	b.APIKey = "k2"
	if a.gateIdentity() == b.gateIdentity() {
		t.Error("different API keys share a gate identity")
	}
	// OPENAI_BASE_URL is the resolved endpoint when the base URL is empty.
	t.Setenv("OPENAI_BASE_URL", "https://gateway.example.invalid/v1")
	viaEnv := Config{Format: llm.FormatOpenAI, APIKey: "k"}
	explicit := Config{Format: llm.FormatOpenAIResponses, BaseURL: "https://gateway.example.invalid/v1", APIKey: "k"}
	if viaEnv.gateIdentity() != explicit.gateIdentity() {
		t.Error("OPENAI_BASE_URL fallback not resolved into gate identity")
	}
}

type countingBody struct {
	io.Reader
	reads *atomic.Int32
}

func (b countingBody) Read(p []byte) (int, error) {
	b.reads.Add(1)
	return b.Reader.Read(p)
}
func (b countingBody) Close() error { return nil }

// With retries disabled a 403 passes through unread, exactly as before the
// gate existed; with retries enabled an oversized 403 is inspected only up
// to the bound, then preserved verbatim and not retried.
func TestQuotaAwareTransport403BodyHandling(t *testing.T) {
	t.Parallel()
	t.Run("passthrough when retries disabled", func(t *testing.T) {
		t.Parallel()
		var reads atomic.Int32
		transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Status:     http.StatusText(http.StatusForbidden),
				Body:       countingBody{Reader: strings.NewReader("forbidden"), reads: &reads},
				Header:     make(http.Header),
			}, nil
		})}
		resp, err := transport.RoundTrip(gateTestRequest(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := reads.Load(); got != 0 {
			t.Fatalf("403 body read %d times with retries disabled, want untouched passthrough", got)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "forbidden" {
			t.Fatalf("body=%q err=%v, want verbatim forbidden", body, err)
		}
	})
	t.Run("oversized body bounded and preserved", func(t *testing.T) {
		t.Parallel()
		big := "cooldown " + strings.Repeat("x", 200<<10)
		var calls atomic.Int32
		transport := quotaAwareTransport{
			rateLimitRetries: 2,
			rateLimitBackoff: time.Millisecond,
			base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return gateTestResponse(http.StatusForbidden, big), nil
			}),
		}
		resp, err := transport.RoundTrip(gateTestRequest(t))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != big {
			t.Fatalf("oversized 403 body not preserved verbatim: got %d bytes, want %d", len(body), len(big))
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls=%d, want 1 (oversized body not classified/retried)", got)
		}
	})
}

// The four gate settings are forwarded into the artex service in both
// Compose files; .env alone only feeds Compose variable substitution.
func TestProviderGateEnvForwardedInCompose(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"../docker-compose.yml", "../docker-compose.ghcr.yml"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{
			"ARTEX_LLM_MAX_CONCURRENT_REQUESTS", "ARTEX_LLM_MIN_REQUEST_INTERVAL",
			"ARTEX_LLM_RATE_LIMIT_RETRIES", "ARTEX_LLM_RATE_LIMIT_BACKOFF",
		} {
			if want := v + ": ${" + v + ":-}"; !strings.Contains(string(raw), want) {
				t.Errorf("%s does not forward %s into the service environment", file, v)
			}
		}
	}
}

// An explicit quota-exhaustion 429 whose body is one byte over the bounded
// inspection limit still normalizes to 402 (classified from the bounded
// prefix), with the full body preserved verbatim for the caller.
func TestQuotaAwareTransportOversizedExplicitQuotaNormalized(t *testing.T) {
	t.Parallel()
	prefix := `{"error":{"code":"insufficient_quota","message":"You exceeded your current quota","padding":"`
	suffix := `"}}`
	body := prefix + strings.Repeat("x", maxRateLimitErrorBody+1-len(prefix)-len(suffix)) + suffix
	if len(body) != maxRateLimitErrorBody+1 {
		t.Fatalf("body is %d bytes, want %d", len(body), maxRateLimitErrorBody+1)
	}
	var calls atomic.Int32
	transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return gateTestResponse(http.StatusTooManyRequests, body), nil
	})}
	resp, err := transport.RoundTrip(gateTestRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("status=%d, want 402 for oversized explicit quota body", resp.StatusCode)
	}
	if string(got) != body {
		t.Fatalf("oversized quota body not preserved verbatim: got %d bytes, want %d", len(got), len(body))
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls=%d, want exactly one request", got)
	}
}

// With the gate/retries disabled, an oversized explicit quota 429 must stop
// after one SDK request exactly like a small one: the bounded-prefix
// classification normalizes it to 402, so the SDK does not retry it as a
// transient rate limit.
func TestProviderDoesNotRetryOversizedExplicitQuota429WithGateDisabled(t *testing.T) {
	t.Parallel()
	prefix := `{"error":{"code":"insufficient_quota","message":"You exceeded your current quota","padding":"`
	suffix := `"}}`
	body := prefix + strings.Repeat("x", maxRateLimitErrorBody+1-len(prefix)-len(suffix)) + suffix
	if len(body) != maxRateLimitErrorBody+1 {
		t.Fatalf("body is %d bytes, want %d", len(body), maxRateLimitErrorBody+1)
	}
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, body)
	}))
	defer upstream.Close()

	cfg := ConfigFrom("openai", "test-model", upstream.URL, "test-key", "")
	cfg.MaxConcurrentRequests = -1
	cfg.MinRequestInterval = -1
	cfg.RateLimitRetries = -1
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamErr error
	for _, err := range provider.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if err != nil {
			streamErr = err
		}
	}
	if streamErr == nil || !IsQuotaExhaustedMessage(streamErr.Error()) {
		t.Fatalf("expected explicit quota error, got %v", streamErr)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("oversized explicit quota request retried: %d requests, want exactly one", got)
	}
}

type closeTrackingBody struct {
	io.Reader
	closes atomic.Int32
}

func (b *closeTrackingBody) Close() error {
	b.closes.Add(1)
	return nil
}

// When waiting is canceled before the request is handed to the transport —
// queueing for the initial gate slot, or spacing a rate-limit retry — the
// request body that will now never be sent is closed instead of leaked.
func TestQuotaAwareTransportCancelledWaitClosesRequestBody(t *testing.T) {
	t.Parallel()
	t.Run("initial gate acquire", func(t *testing.T) {
		t.Parallel()
		gate := newProviderGate(1, 0)
		release, err := gate.acquire(context.Background()) // hold the only slot
		if err != nil {
			t.Fatal(err)
		}
		defer release()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://example.invalid/v1/chat/completions", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		body := &closeTrackingBody{Reader: strings.NewReader(`{}`)}
		req.Body = body
		var calls atomic.Int32
		transport := quotaAwareTransport{
			gate: gate,
			base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return gateTestResponse(http.StatusOK, "ok"), nil
			}),
		}
		resp, err := transport.RoundTrip(req)
		if resp != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("resp=%v err=%v, want nil/context.Canceled", resp, err)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("base transport called %d times, want 0", got)
		}
		if got := body.closes.Load(); got != 1 {
			t.Fatalf("request body closed %d times, want 1", got)
		}
	})

	t.Run("retry spacing wait", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://example.invalid/v1/chat/completions", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		// GetBody is called once for the capture snapshot and again to build
		// the retry clone; signal on the second so the test cancels while
		// the retry is spacing, after its fresh body exists.
		var getBodyCalls atomic.Int32
		var bodiesMu sync.Mutex
		var bodies []*closeTrackingBody
		retryBodyReady := make(chan struct{})
		req.GetBody = func() (io.ReadCloser, error) {
			body := &closeTrackingBody{Reader: strings.NewReader(`{}`)}
			bodiesMu.Lock()
			bodies = append(bodies, body)
			bodiesMu.Unlock()
			if getBodyCalls.Add(1) == 2 {
				close(retryBodyReady)
			}
			return body, nil
		}
		var calls atomic.Int32
		transport := quotaAwareTransport{
			gate:             newProviderGate(0, 5*time.Second),
			rateLimitRetries: 1,
			rateLimitBackoff: time.Millisecond,
			base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				_, _ = io.ReadAll(req.Body)
				_ = req.Body.Close()
				return gateTestResponse(http.StatusTooManyRequests, `{"message":"rate limit exceeded"}`), nil
			}),
		}
		type result struct {
			resp *http.Response
			err  error
		}
		done := make(chan result, 1)
		go func() {
			resp, err := transport.RoundTrip(req)
			done <- result{resp, err}
		}()
		select {
		case <-retryBodyReady:
		case <-time.After(2 * time.Second):
			t.Fatal("retry body was never created")
		}
		cancel()
		var res result
		select {
		case res = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RoundTrip did not return after cancellation")
		}
		if res.err != nil {
			t.Fatal(res.err)
		}
		defer res.resp.Body.Close()
		if res.resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status=%d, want last 429 response", res.resp.StatusCode)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("base transport called %d times, want 1 (retry never sent)", got)
		}
		bodiesMu.Lock()
		defer bodiesMu.Unlock()
		if len(bodies) != 2 {
			t.Fatalf("GetBody produced %d bodies, want snapshot + retry", len(bodies))
		}
		if got := bodies[1].closes.Load(); got != 1 {
			t.Fatalf("retry request body closed %d times, want 1", got)
		}
	})
}
