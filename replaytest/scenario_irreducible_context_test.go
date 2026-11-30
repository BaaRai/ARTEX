package replaytest

import (
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
)

// When the context the host manages is more than the window can hold even with
// everything that may be dropped dropped, the host stops before the provider: no
// request is sent, the error says the protected context cannot fit, and nothing is
// recorded as a call. The same worker with a context that fits sends its request.

func TestScenarioIrreducibleContextStopsBeforeTheWire(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		t.Run(a.String(), func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				summary string
				windowK int
				budget  string // the budget the error must name
				fits    bool
			}{
				// The prompt and the tool schemas alone are about 47,000 tokens by the host's estimate
				// (the output reserve included), more than the smallest window the configuration allows.
				{"the smallest window cannot hold the prompt and the tools", markerAlpha + " probe", 8, "configured budget 32000", false},
				// 800 KB of intent text is about 200,000 tokens, which no window of the default size holds.
				{"a protected context larger than the default window", markerAlpha + " " + strings.Repeat("protected context ", 45000), 200, "configured budget 200000", false},
				{"a context that fits", markerAlpha + " probe", 200, "", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := newRig(t)
					g := r.newGraph("irreducible goal", tc.summary)
					w := startWire(t, trackedFixture(t, "irreducible-context"), r.placeholders())
					cfg := providerConfig(a, w, noRetry)
					cfg.ContextWindowK = tc.windowK
					wk := r.worker(cfg)
					wk.SetNoaEnabled(func() bool { return true })
					out := r.runWorker(wk, g)
					n := len(w.exchanges())
					if tc.fits {
						if out.err != nil || out.reason != "completed" || n != 1 {
							t.Fatalf("a context that fits: reason %q, error %v, %d requests, want a completed run and one request", out.reason, out.err, n)
						}
						return
					}
					if n != 0 {
						t.Errorf("%d requests reached the wire, want none", n)
					}
					if !errors.Is(out.err, agent.ErrNOAContextBudget) {
						t.Fatalf("the run ended with reason %q and error %v, want the context budget error", out.reason, out.err)
					}
					for _, want := range []string{"protected context cannot fit", tc.budget} {
						if !strings.Contains(out.err.Error(), want) {
							t.Errorf("the error does not say %q: %v", want, out.err)
						}
					}
					if rows := r.usageRows(g); len(rows) != 0 {
						t.Errorf("%d ledger rows for a call that was never made", len(rows))
					}
				})
			}
		})
	}
}
