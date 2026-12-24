package llmpool

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestFailoverSimulatedColabOutage(t *testing.T) {
	outages := []struct {
		name string
		err  error
	}{
		{"cloudflare 502 bad gateway", errors.New("HTTP 502 Bad Gateway: cloudflared origin unreachable")},
		{"cloudflare 530 tunnel down", errors.New("HTTP 530 Origin DNS Error")},
		{"transport EOF on dropped runtime", io.ErrUnexpectedEOF},
		{"provider timeout while caller ctx live", context.DeadlineExceeded},
	}

	for _, tc := range outages {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeProv{name: "colab-a100", errs: []error{tc.err}}
			secondary := okProv("secondary-fallback", "served-by-secondary")

			pool := NewFailoverChain([]*Member{
				{ID: 2, Name: "secondary", Model: "fallback-model", Rank: 10, WindowTokens: 128000, Prov: secondary},
				{ID: 1, Name: "colab-primary", Model: "qwen3.8-27b-heretic", Rank: RankActive, Active: true, WindowTokens: 128000, Prov: primary},
			}, NewRegistry(nil, nil))

			if pool.Head().ID != 1 {
				t.Fatalf("Head().ID=%d, want 1 (RankActive)", pool.Head().ID)
			}

			var gotStream strings.Builder
			for ev, err := range pool.Stream(t.Context(), llm.CompletionRequest{}) {
				if err != nil {
					t.Fatalf("Stream failed despite healthy secondary: %v", err)
				}
				if ev.Type == llm.SETextDelta {
					gotStream.WriteString(ev.Text)
				}
			}
			if gotStream.String() != "served-by-secondary" {
				t.Fatalf("Stream text=%q, want served-by-secondary", gotStream.String())
			}
			if primary.calls != 1 || secondary.calls != 1 {
				t.Fatalf("calls primary=%d secondary=%d, want 1 and 1", primary.calls, secondary.calls)
			}

			msg, _, _, err := pool.Complete(t.Context(), llm.CompletionRequest{})
			if err != nil {
				t.Fatalf("Complete failed despite healthy secondary: %v", err)
			}
			if len(msg.Content) == 0 || msg.Content[0].Text != "served-by-secondary" {
				t.Fatalf("Complete content=%+v, want served-by-secondary", msg.Content)
			}
		})
	}
}

func TestFailoverRespectsWindowTokensDuringOutage(t *testing.T) {
	primary := &fakeProv{name: "colab-128k", errs: []error{errors.New("HTTP 503 Service Unavailable")}}
	smallSec := okProv("small-32k", "from-32k")
	largeSec := okProv("large-128k", "from-128k")

	pool := NewFailoverChain([]*Member{
		{ID: 1, Name: "colab-128k", Rank: RankActive, WindowTokens: 128000, Prov: primary},
		{ID: 2, Name: "small-32k", Rank: 20, WindowTokens: 32000, Prov: smallSec},
		{ID: 3, Name: "large-128k", Rank: 10, WindowTokens: 128000, Prov: largeSec},
	}, NewRegistry(nil, nil))

	req := llm.CompletionRequest{MaxTokens: 50000}
	msg, _, _, err := pool.Complete(t.Context(), req)
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if len(msg.Content) == 0 || msg.Content[0].Text != "from-128k" {
		t.Fatalf("got %+v, want from-128k", msg.Content)
	}
	if smallSec.calls != 0 {
		t.Fatalf("small-32k was called %d times, want 0 (skipped by WindowTokens)", smallSec.calls)
	}
	if largeSec.calls != 1 {
		t.Fatalf("large-128k calls=%d, want 1", largeSec.calls)
	}
}
