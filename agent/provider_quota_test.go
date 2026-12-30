package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
