package replaytest

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/mkilijanek/artex/llmreplay"
)

// Caching and no caching. What the host does is to put cache markers on the Messages
// dialect, as the flag says, and to carry nothing of the kind on the chat dialect.
// What the provider reports (cache read and write counters) is a number the host
// stores: reported ones reach the ledger as they are, and when the provider reports
// no usage at all the ledger holds zeros that say nothing, which a reader must take
// for unknown and never for a miss.

// cachingRun runs the planner of the scenario for two rounds under a variant; change
// edits the tracked fixture on its way in (it is the same file in every run).
func cachingRun(t *testing.T, a adapter, v variant, change func(map[string]any)) *observation {
	t.Helper()
	r := newRig(t)
	g := r.newGraph("caching goal", markerAlpha+" probe")
	doc := trackedFixture(t, "caching")
	if change != nil {
		var m map[string]any
		if err := json.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		doc = string(b)
	}
	sc := scenario{id: "scenario-caching", a: a, planner: true, doc: func(*seeds) string { return doc }}
	o := observe(r, &seeds{g: g}, sc, v)
	if o.counts.Unmatched != 0 || len(o.reqs) != 2 || len(o.usage) != 2 {
		t.Fatalf("unmatched %d, %d requests, %d ledger rows, want 0, 2 and 2", o.counts.Unmatched, len(o.reqs), len(o.usage))
	}
	return o
}

// withoutUsage serves the same script with no usage object in any answer.
func withoutUsage(m map[string]any) {
	m["usage"] = map[string]any{"mode": "absent"}
	for _, l := range m["lanes"].([]any) {
		for _, s := range l.(map[string]any)["steps"].([]any) {
			delete(s.(map[string]any), "usage")
		}
	}
}

// cacheReading says what a stored cache counter allows a reader to say: a number above
// zero is a reported hit; zeros are unknown, not a miss.
func cacheReading(rows []usageRow) string {
	for _, u := range rows {
		if u.CacheRead > 0 || u.CacheWrite > 0 {
			return "reported"
		}
	}
	return "unknown"
}

func TestScenarioCachingMessagesDialectGainsOneMarkerPerRoundWithTheFlag(t *testing.T) {
	b := cachingRun(t, anthropicStream, variants[0], nil)
	c := cachingRun(t, anthropicStream, variants[3], nil) // C3: ARTEX_CACHE_PREFIX=1
	if c.v.name != "C3" {
		t.Fatalf("variant %s is not C3", c.v.name)
	}
	// B puts no marker of its own in this harness; the figure is read, not assumed.
	for i := range c.reqs {
		bm, cm := len(b.reqs[i].CacheMarkers), len(c.reqs[i].CacheMarkers)
		if cm != bm+1 {
			t.Errorf("round %d: %d markers under C3 and %d under B, want one more", i, cm, bm)
		}
	}
	// The marked prefix is the same for the two goals and holds neither, so a provider
	// could reuse it from one round to the next.
	p0, p1 := markedPrefix(t, c.reqs[0]), markedPrefix(t, c.reqs[1])
	if p0 == nil || !bytes.Equal(p0, p1) {
		t.Errorf("the marked prefix differs between the two rounds (%d and %d bytes)", len(p0), len(p1))
	}
	for _, goal := range []string{goalOne, goalTwo} {
		if bytes.Contains(p0, []byte(goal)) {
			t.Errorf("a goal is inside the marked prefix")
		}
	}
	sims := make([]llmreplay.SimRequest, len(c.reqs))
	for i, rq := range c.reqs {
		sims[i] = llmreplay.SimRequest{Session: rq.Session, Dialect: rq.Dialect, Body: rq.Body, Markers: rq.CacheMarkers}
	}
	if reuse, err := llmreplay.SimulatePrefixReuse(sims); err != nil || reuse[1].ReusedBytes == 0 || reuse[0].ReusedBytes != 0 {
		t.Errorf("simulated reuse of the marked prefix: %+v, %v; want none in the first round and some in the second", reuse, err)
	}
	// What the provider reported reaches the ledger as it is, markers or not.
	for name, o := range map[string]*observation{"B": b, "C3": c} {
		for i, u := range o.usage {
			if u.CacheRead != 800 || u.CacheWrite != 100 {
				t.Errorf("%s round %d: ledger cache read %d and write %d, want 800 and 100", name, i, u.CacheRead, u.CacheWrite)
			}
		}
		if got := cacheReading(o.usage); got != "reported" {
			t.Errorf("%s: the cache reads as %q, want reported", name, got)
		}
	}
	t.Logf("markers per round: B %d and %d, C3 %d and %d", len(b.reqs[0].CacheMarkers), len(b.reqs[1].CacheMarkers), len(c.reqs[0].CacheMarkers), len(c.reqs[1].CacheMarkers))
}

func TestScenarioCachingChatDialectCarriesNoMarkerWithOrWithoutTheFlag(t *testing.T) {
	for _, v := range []variant{variants[0], variants[3]} {
		t.Run(v.name, func(t *testing.T) {
			o := cachingRun(t, ollamaStream, v, nil)
			for i, rq := range o.reqs {
				if len(rq.CacheMarkers) != 0 || bytes.Contains(rq.Body, []byte("cache_control")) {
					t.Errorf("round %d: a cache marker on the chat dialect", i)
				}
			}
			// The chat dialect has a field for cached tokens read and none for tokens written.
			for i, u := range o.usage {
				if u.CacheRead != 800 || u.CacheWrite != 0 {
					t.Errorf("round %d: ledger cache read %d and write %d, want 800 and 0", i, u.CacheRead, u.CacheWrite)
				}
			}
			if got := cacheReading(o.usage); got != "reported" {
				t.Errorf("the cache reads as %q, want reported", got)
			}
		})
	}
}

func TestScenarioCachingNoUsageReadsAsUnknownNeverAsAMiss(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		t.Run(a.String(), func(t *testing.T) {
			o := cachingRun(t, a, variants[0], withoutUsage)
			for i, u := range o.usage {
				if u.Input != 0 || u.Output != 0 || u.CacheRead != 0 || u.CacheWrite != 0 {
					t.Errorf("round %d: the ledger holds %+v for answers with no usage", i, u)
				}
			}
			if got := cacheReading(o.usage); got != "unknown" {
				t.Errorf("answers with no usage read as %q, want unknown", got)
			}
			// The server knows it sent no usage, which the table cannot say: the report cells are
			// absent, with no number to be taken for a zero.
			provider, fixture, err := llmreplay.ObservedUsage(exchangesOf(o.reqs), false)
			if err != nil {
				t.Fatal(err)
			}
			for name, c := range map[string]llmreplay.Count{"input": provider.Input, "output": provider.Output, "cache read": provider.CacheRead, "cache write": provider.CacheWrite} {
				if c.Source() != llmreplay.SourceAbsent || c.HasNumber() {
					t.Errorf("provider %s cell: source %s, number %v; want absent and no number", name, c.Source(), c.HasNumber())
				}
			}
			if fixture != nil {
				t.Errorf("fixture usage cells are set for a run with no scripted usage")
			}
		})
	}
}

// exchangesOf lists the exchanges behind a list of requests.
func exchangesOf(reqs []request) []llmreplay.Exchange {
	out := make([]llmreplay.Exchange, len(reqs))
	for i, rq := range reqs {
		out[i] = rq.Exchange
	}
	return out
}
