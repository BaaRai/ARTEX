package llmpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// refusalHTTPProvider builds a real Norma provider speaking HTTP to an httptest
// server and wraps it with the production recorder, so stop reasons and usage
// travel the same path as in a live deployment.
func refusalHTTPProvider(t *testing.T, providerName, model string, handler http.HandlerFunc) (llm.Provider, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	cfg := agent.ConfigFrom(providerName, model, srv.URL, "synthetic-key", "")
	cfg.Retry.ConnectAttempts = -1
	cfg.Retry.EmptyAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider(%s): %v", providerName, err)
	}
	return llmrec.Wrap(prov, nil, model, model, "", "", func() bool { return false }), &hits
}

func anthropicSSERefusal(w http.ResponseWriter, stopReason string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","model":"refusing","content":[],"stop_reason":null,"usage":{"input_tokens":12,"output_tokens":0}}}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"` + stopReason + `"},"usage":{"output_tokens":0}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"))
}

func anthropicSSEText(w http.ResponseWriter, text, stopReason string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","model":"fallback","content":[],"stop_reason":null,"usage":{"input_tokens":9,"output_tokens":0}}}` + "\n\n" +
		"event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + text + `"}}` + "\n\n" +
		"event: content_block_stop\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"` + stopReason + `"},"usage":{"output_tokens":3}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"))
}

func anthropicJSON(w http.ResponseWriter, text, stopReason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	content := "[]"
	if text != "" {
		content = `[{"type":"text","text":"` + text + `"}]`
	}
	_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"test","content":` + content +
		`,"stop_reason":"` + stopReason + `","usage":{"input_tokens":10,"output_tokens":2}}`))
}

func openAISSEFinish(w http.ResponseWriter, text, finishReason string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if text != "" {
		_, _ = w.Write([]byte(`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"` + text + `"}}]}` + "\n\n"))
	}
	_, _ = w.Write([]byte(`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"` + finishReason + `"}]}` + "\n\n" +
		"data: [DONE]\n\n"))
}

func openAIJSONFinish(w http.ResponseWriter, text, finishReason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	content := "null"
	if text != "" {
		content = `"` + text + `"`
	}
	_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","model":"test","choices":[{"index":0,"message":{"role":"assistant","content":` + content +
		`},"finish_reason":"` + finishReason + `"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
}

// refusalRecorderCtx attaches sinks to observe the stop reason and usage of
// every member attempt recorded by llmrec, including refused ones.
func refusalRecorderCtx() (context.Context, func() []string, func() []llm.Usage) {
	var mu sync.Mutex
	var stops []string
	var usages []llm.Usage
	ctx := llmrec.WithStopSink(context.Background(), func(stop string) {
		mu.Lock()
		defer mu.Unlock()
		stops = append(stops, stop)
	})
	ctx = llmrec.WithUsageSink(ctx, func(u llm.Usage) {
		mu.Lock()
		defer mu.Unlock()
		usages = append(usages, u)
	})
	getStops := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), stops...)
	}
	getUsages := func() []llm.Usage {
		mu.Lock()
		defer mu.Unlock()
		return append([]llm.Usage(nil), usages...)
	}
	return ctx, getStops, getUsages
}

// A provider that answers HTTP 200 with Anthropic stop_reason "refusal" must
// hand the request to the next profile, for both Stream and Complete, without
// treating the provider as unhealthy and while recording both attempts.
func TestFailoverOnAnthropicRefusalStopReason(t *testing.T) {
	for _, api := range []string{"stream", "complete"} {
		t.Run(api, func(t *testing.T) {
			provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					anthropicSSERefusal(w, "refusal")
				} else {
					anthropicJSON(w, "", "refusal")
				}
			})
			provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					anthropicSSEText(w, "backup-answer", "end_turn")
				} else {
					anthropicJSON(w, "backup-answer", "end_turn")
				}
			})
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, reg)
			ctx, stops, usages := refusalRecorderCtx()
			req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

			var text string
			var stop string
			if api == "stream" {
				var err error
				text, err = drain(p.Stream(ctx, req))
				if err != nil {
					t.Fatalf("Stream err = %v, want failover to backup", err)
				}
			} else {
				msg, sr, _, err := p.Complete(ctx, req)
				if err != nil {
					t.Fatalf("Complete err = %v, want failover to backup", err)
				}
				text, stop = msg.Text(), sr
			}
			if text != "backup-answer" {
				t.Fatalf("text = %q, want %q", text, "backup-answer")
			}
			if api == "complete" && stop != "end_turn" {
				t.Fatalf("Complete stop reason = %q, want end_turn", stop)
			}
			if hitsA.Load() != 1 || hitsB.Load() != 1 {
				t.Fatalf("provider HTTP hits: primary=%d backup=%d, want 1/1", hitsA.Load(), hitsB.Load())
			}
			gotStops := stops()
			if len(gotStops) != 2 || gotStops[0] != "refusal" || gotStops[1] != "end_turn" {
				t.Fatalf("recorded stop reasons = %v, want [refusal end_turn]", gotStops)
			}
			if len(usages()) != 2 {
				t.Fatalf("recorded usage calls = %d, want both member attempts", len(usages()))
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
				t.Fatalf("refused profile state = %+v, want neutral (no breaker penalty)", st)
			}
		})
	}
}

// OpenAI-compatible HTTP 200 with finish_reason "content_filter" is the same
// provider-level refusal on a different wire format.
func TestFailoverOnOpenAIContentFilterRefusal(t *testing.T) {
	for _, api := range []string{"stream", "complete"} {
		t.Run(api, func(t *testing.T) {
			provA, hitsA := refusalHTTPProvider(t, "openai", "primary", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					openAISSEFinish(w, "", "content_filter")
				} else {
					openAIJSONFinish(w, "", "content_filter")
				}
			})
			provB, hitsB := refusalHTTPProvider(t, "openai", "backup", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					openAISSEFinish(w, "openai-backup", "stop")
				} else {
					openAIJSONFinish(w, "openai-backup", "stop")
				}
			})
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, reg)
			ctx, stops, _ := refusalRecorderCtx()
			req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

			var text string
			if api == "stream" {
				var err error
				text, err = drain(p.Stream(ctx, req))
				if err != nil {
					t.Fatalf("Stream err = %v, want failover", err)
				}
			} else {
				msg, _, _, err := p.Complete(ctx, req)
				if err != nil {
					t.Fatalf("Complete err = %v, want failover", err)
				}
				text = msg.Text()
			}
			if text != "openai-backup" {
				t.Fatalf("text = %q, want %q", text, "openai-backup")
			}
			if hitsA.Load() != 1 || hitsB.Load() != 1 {
				t.Fatalf("provider HTTP hits: primary=%d backup=%d, want 1/1", hitsA.Load(), hitsB.Load())
			}
			if got := stops(); len(got) != 2 || got[0] != "content_filter" || got[1] != "end_turn" {
				t.Fatalf("recorded stop reasons = %v, want [content_filter end_turn]", got)
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
				t.Fatalf("refused profile state = %+v, want neutral", st)
			}
		})
	}
}

// Normal non-refusal success must not fail over, and the existing content-policy
// error classification must stay intact: a cyber_policy 400 fails over without a
// breaker penalty, while a plain malformed 400 still surfaces as-is.
func TestRefusalFailoverDoesNotRegressOtherPaths(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

	t.Run("normal success stays on primary", func(t *testing.T) {
		for _, api := range []string{"stream", "complete"} {
			provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					anthropicSSEText(w, "primary-ok", "end_turn")
				} else {
					anthropicJSON(w, "primary-ok", "end_turn")
				}
			})
			provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
				anthropicSSEText(w, "backup-should-not-run", "end_turn")
			})
			p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, NewRegistry(nil, nil))
			var text string
			if api == "stream" {
				var err error
				text, err = drain(p.Stream(context.Background(), req))
				if err != nil {
					t.Fatalf("Stream err = %v", err)
				}
			} else {
				msg, _, _, err := p.Complete(context.Background(), req)
				if err != nil {
					t.Fatalf("Complete err = %v", err)
				}
				text = msg.Text()
			}
			if text != "primary-ok" || hitsA.Load() != 1 || hitsB.Load() != 0 {
				t.Fatalf("%s: text=%q hits=(%d,%d), want primary-ok / (1,0)", api, text, hitsA.Load(), hitsB.Load())
			}
		}
	})

	t.Run("content policy 400 error still fails over without breaker penalty", func(t *testing.T) {
		for _, api := range []string{"stream", "complete"} {
			provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"content_policy_violation"}}`))
			})
			provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
				if api == "stream" {
					anthropicSSEText(w, "after-400", "end_turn")
				} else {
					anthropicJSON(w, "after-400", "end_turn")
				}
			})
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, reg)
			var text string
			if api == "stream" {
				var err error
				text, err = drain(p.Stream(context.Background(), req))
				if err != nil {
					t.Fatalf("Stream err = %v", err)
				}
			} else {
				msg, _, _, err := p.Complete(context.Background(), req)
				if err != nil {
					t.Fatalf("Complete err = %v", err)
				}
				text = msg.Text()
			}
			if text != "after-400" || hitsA.Load() != 1 || hitsB.Load() != 1 {
				t.Fatalf("%s: text=%q hits=(%d,%d), want after-400 / (1,1)", api, text, hitsA.Load(), hitsB.Load())
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
				t.Fatalf("%s: state = %+v, want neutral on content policy refusal", api, st)
			}
		}
	})

	t.Run("plain malformed 400 still does not fail over", func(t *testing.T) {
		for _, api := range []string{"stream", "complete"} {
			provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"malformed prompt"}}`))
			})
			provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
				anthropicSSEText(w, "should-not-run", "end_turn")
			})
			p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, NewRegistry(nil, nil))
			var err error
			if api == "stream" {
				_, err = drain(p.Stream(context.Background(), req))
			} else {
				_, _, _, err = p.Complete(context.Background(), req)
			}
			if err == nil || !strings.Contains(err.Error(), "status 400") {
				t.Fatalf("%s: err = %v, want status 400", api, err)
			}
			if hitsA.Load() != 1 || hitsB.Load() != 0 {
				t.Fatalf("%s: hits=(%d,%d), want (1,0)", api, hitsA.Load(), hitsB.Load())
			}
		}
	})
}

// A single-member chain and a chain whose last member also refuses must still
// surface the refusal stop reason to the caller, unchanged.
func TestRefusalStopReasonSurfacedWhenNoFallbackAvailable(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

	t.Run("single member", func(t *testing.T) {
		provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
			anthropicSSERefusal(w, "refusal")
		})
		p := New([]*Member{member(1, "primary", RankActive, provA)}, NewRegistry(nil, nil))
		ctx, stops, _ := refusalRecorderCtx()
		text, err := drain(p.Stream(ctx, req))
		if err != nil || text != "" {
			t.Fatalf("Stream = %q, %v, want empty text and no error", text, err)
		}
		if hitsA.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hitsA.Load())
		}
		if got := stops(); len(got) != 1 || got[0] != "refusal" {
			t.Fatalf("recorded stop reasons = %v, want [refusal]", got)
		}
	})

	t.Run("every member refuses", func(t *testing.T) {
		provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
			anthropicSSERefusal(w, "refusal")
		})
		provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
			anthropicSSERefusal(w, "refusal")
		})
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, reg)
		ctx, stops, _ := refusalRecorderCtx()
		text, err := drain(p.Stream(ctx, req))
		if err != nil || text != "" {
			t.Fatalf("Stream = %q, %v, want empty text and no error", text, err)
		}
		if hitsA.Load() != 1 || hitsB.Load() != 1 {
			t.Fatalf("HTTP hits = (%d,%d), want (1,1)", hitsA.Load(), hitsB.Load())
		}
		if got := stops(); len(got) != 2 || got[0] != "refusal" || got[1] != "refusal" {
			t.Fatalf("recorded stop reasons = %v, want [refusal refusal]", got)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
			t.Fatalf("refused profile state = %+v, want neutral", st)
		}
	})
}

// A refusal that already emitted partial text must not be retried: the pool's
// hard rule forbids abandoning a member after output reached the caller.
func TestNoFailoverOnRefusalAfterEmit(t *testing.T) {
	provA, hitsA := refusalHTTPProvider(t, "anthropic", "primary", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: content_block_delta\n" +
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}}` + "\n\n" +
			"event: message_delta\n" +
			`data: {"type":"message_delta","delta":{"stop_reason":"refusal"},"usage":{"output_tokens":1}}` + "\n\n" +
			"event: message_stop\n" +
			`data: {"type":"message_stop"}` + "\n\n"))
	})
	provB, hitsB := refusalHTTPProvider(t, "anthropic", "backup", func(w http.ResponseWriter, _ *http.Request) {
		anthropicSSEText(w, "backup", "end_turn")
	})
	p := New([]*Member{member(1, "primary", 10, provA), member(2, "backup", 5, provB)}, NewRegistry(nil, nil))
	text, err := drain(p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}))
	if err != nil || text != "partial" {
		t.Fatalf("Stream = %q, %v, want partial / nil", text, err)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("HTTP hits = (%d,%d), want (1,0) — no failover after emit", hitsA.Load(), hitsB.Load())
	}
}
