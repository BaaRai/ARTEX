package replaytest

import (
	"testing"

	"github.com/mkilijanek/artex/agent"
)

// The provider adapters retry some faults by themselves, below the usage ledger: a
// connection that is reset, an answer that is empty, a rate limit with no word of a
// quota. These are asserted on the wire only, where the retries are visible; the
// ledger holds at most one row per call, never more rows than requests. The counts are
// those of the adapter table of this package (a reset or a rate limit is asked four
// times, an empty answer three times by the chat adapter and once by the other).

type sdkFaultCase struct {
	name, marker string
	want         func(a adapter) expect
	quota        bool // an error that reads as an exhausted quota
}

func sdkFaultCases() []sdkFaultCase {
	return []sdkFaultCase{
		{name: "connection reset", marker: "FIXTURE-FAULT-RESET", want: same(4, true)},
		{name: "empty answer", marker: "FIXTURE-FAULT-EMPTY", want: func(a adapter) expect {
			if a.dialect == "openai-chat" {
				return expect{3, false}
			}
			return expect{1, false}
		}},
		{name: "plain rate limit", marker: "FIXTURE-FAULT-RATELIMIT", want: same(4, true)},
		{name: "two transient faults then an answer", marker: "FIXTURE-FAULT-RECOVER", want: same(3, false)},
	}
}

func TestScenarioSDKFaultsAreCountedOnTheWire(t *testing.T) {
	for _, fc := range sdkFaultCases() {
		for _, a := range allAdapters {
			t.Run(fc.name+"/"+a.String(), func(t *testing.T) {
				r := newRig(t)
				g := r.newGraph("sdk fault goal", fc.marker+" probe")
				w := startWire(t, trackedFixture(t, "sdk-faults"), r.placeholders())
				out := r.runWorker(r.worker(providerConfig(a, w, fastRetry)), g)
				want := fc.want(a)
				reqs := w.requests(t)
				if len(reqs) != want.wire {
					t.Errorf("%d requests reached the wire, want %d (error %v)", len(reqs), want.wire, out.err)
				}
				if failed := out.err != nil; failed != want.failed {
					t.Errorf("run failed = %v (reason %q, error %v), want %v", failed, out.reason, out.err, want.failed)
				}
				if out.err != nil && agent.IsQuotaExhaustedMessage(out.err.Error()) {
					t.Errorf("a fault with no word of a quota reads as an exhausted quota: %v", out.err)
				}
				// Every request went to the lane of its fault and none was left unanswered.
				for i, rq := range reqs {
					if rq.Lane == "" || rq.Step != i {
						t.Errorf("request %d: lane %q, step %d", i, rq.Lane, rq.Step)
					}
				}
				if rows := r.usageRows(g); len(rows) > len(reqs) {
					t.Errorf("%d ledger rows for %d wire requests: the ledger can never hold more rows than the wire saw", len(rows), len(reqs))
				}
				if c := w.srv.Counts(); c.Unmatched != 0 {
					t.Errorf("%d unmatched requests", c.Unmatched)
				}
			})
		}
	}
}
