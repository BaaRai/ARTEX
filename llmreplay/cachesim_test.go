package llmreplay

import (
	"strings"
	"testing"
)

// anthropicBody writes the request by hand, in the order the adapter writes
// it (system first), so that the bytes before a marker are the same for two
// requests with the same system block.
func anthropicBody(system, user string, markUser bool) string {
	mark := `,"cache_control":{"type":"ephemeral"}`
	u := ""
	if markUser {
		u = mark
	}
	return `{"model":"m","max_tokens":10,"system":[{"type":"text","text":` + mustJSON(system) + mark + `}],` +
		`"messages":[{"role":"user","content":[{"type":"text","text":` + mustJSON(user) + u + `}]}]}`
}

func simReq(t *testing.T, session, body string) SimRequest {
	t.Helper()
	markers, err := scanCacheMarkers([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return SimRequest{Session: session, Dialect: dialectAnthropicMessages, Body: []byte(body), Markers: markers}
}

func TestSimulatedPrefixReuseAnthropic(t *testing.T) {
	r1 := simReq(t, "s1", anthropicBody("SYSTEM PROMPT", "first", false))
	r2 := simReq(t, "s1", anthropicBody("SYSTEM PROMPT", "second", false))
	r3 := simReq(t, "s2", anthropicBody("OTHER PROMPT!", "first", false))
	r4 := simReq(t, "s3", anthropicBody("SYSTEM PROMPT", "second", true))
	got, err := SimulatePrefixReuse([]SimRequest{r1, r2, r3, r4})
	if err != nil {
		t.Fatal(err)
	}
	end1 := r1.Markers[0].End
	if len(got) != 4 {
		t.Fatalf("%d results", len(got))
	}
	if got[0] != (PrefixReuse{MarkedPrefixBytes: end1, ReusedBytes: 0}) {
		t.Errorf("the first request has nothing to reuse: %+v", got[0])
	}
	if got[1] != (PrefixReuse{MarkedPrefixBytes: end1, ReusedBytes: end1}) {
		t.Errorf("the second request repeats the marked system block: %+v (end %d)", got[1], end1)
	}
	if got[2].ReusedBytes != 0 || got[2].MarkedPrefixBytes != r3.Markers[0].End {
		t.Errorf("a different system block reuses nothing: %+v", got[2])
	}
	// Reuse is looked for across sessions: the prefix is byte-identical to an earlier one of the run.
	// The second marker of r4 closes after the user block, which is new; the first marker is reused.
	if len(r4.Markers) != 2 {
		t.Fatalf("r4 markers: %+v", r4.Markers)
	}
	last := r4.Markers[1].End
	if got[3].MarkedPrefixBytes != last || got[3].ReusedBytes != r4.Markers[0].End {
		t.Errorf("r4 = %+v, markers %+v", got[3], r4.Markers)
	}
}

func TestSimulatedPrefixReuseOnlyLooksBackwards(t *testing.T) {
	a := simReq(t, "s1", anthropicBody("SAME", "x", false))
	b := simReq(t, "s1", anthropicBody("SAME", "y", false))
	ab, _ := SimulatePrefixReuse([]SimRequest{a, b})
	ba, _ := SimulatePrefixReuse([]SimRequest{b, a})
	if len(ab) != 2 || len(ba) != 2 {
		t.Fatalf("results: %d and %d, want 2 each", len(ab), len(ba))
	}
	if ab[0].ReusedBytes != 0 || ba[0].ReusedBytes != 0 || ab[1].ReusedBytes == 0 || ba[1].ReusedBytes == 0 {
		t.Errorf("ab=%+v ba=%+v", ab, ba)
	}
	// Two markers of one request do not reuse each other.
	one, _ := SimulatePrefixReuse([]SimRequest{simReq(t, "s", anthropicBody("SAME", "x", true))})
	if len(one) != 1 {
		t.Fatalf("%d results, want 1", len(one))
	}
	if one[0].ReusedBytes != 0 {
		t.Errorf("a request reused its own prefix: %+v", one[0])
	}
}

func openAIReq(session, body string) SimRequest {
	return SimRequest{Session: session, Dialect: dialectOpenAIChat, Body: []byte(body)}
}

func TestSimulatedPrefixReuseOpenAIUsesTheSessionsPreviousRequest(t *testing.T) {
	head := `{"model":"m","messages":[{"role":"system","content":"` + strings.Repeat("s", 50) + `"},`
	b1 := head + `{"role":"user","content":"one"}]}`
	b2 := head + `{"role":"user","content":"two"}]}`
	b3 := head + `{"role":"user","content":"two"}]}`
	got, err := SimulatePrefixReuse([]SimRequest{openAIReq("a", b1), openAIReq("b", b2), openAIReq("a", b2), openAIReq("b", b3)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("%d results, want 4", len(got))
	}
	common := len(head) + len(`{"role":"user","content":"`)
	if got[0].ReusedBytes != 0 || got[1].ReusedBytes != 0 {
		t.Errorf("the first request of a session reuses nothing: %+v %+v", got[0], got[1])
	}
	if got[2].ReusedBytes != common {
		t.Errorf("session a: reused %d, want %d", got[2].ReusedBytes, common)
	}
	if got[3].ReusedBytes != len(b3) {
		t.Errorf("session b repeats its request exactly: reused %d, want %d", got[3].ReusedBytes, len(b3))
	}
	for i, g := range got {
		if g.MarkedPrefixBytes != 0 {
			t.Errorf("request %d: the OpenAI dialect has no markers: %+v", i, g)
		}
	}
}

func TestSimulatePrefixReuseRefusals(t *testing.T) {
	if _, err := SimulatePrefixReuse([]SimRequest{{Dialect: "gemini", Body: []byte("{}")}}); err == nil {
		t.Error("unknown dialect accepted")
	}
	bad := SimRequest{Session: "s", Dialect: dialectAnthropicMessages, Body: []byte(`{}`), Markers: []CacheMarker{{Path: "system[0]", End: 99}}}
	if _, err := SimulatePrefixReuse([]SimRequest{bad}); err == nil {
		t.Error("a marker past the end of the body accepted")
	}
	neg := SimRequest{Session: "s", Dialect: dialectAnthropicMessages, Body: []byte(`{}`), Markers: []CacheMarker{{Path: "system[0]", End: -1}}}
	if _, err := SimulatePrefixReuse([]SimRequest{neg}); err == nil {
		t.Error("a negative marker offset accepted")
	}
	if got, err := SimulatePrefixReuse(nil); err != nil || len(got) != 0 {
		t.Errorf("no requests: %v %v", got, err)
	}
}

func TestSimulatedCacheSumsIntoRowCells(t *testing.T) {
	r1 := simReq(t, "s1", anthropicBody("SYSTEM PROMPT", "first", false))
	r2 := simReq(t, "s1", anthropicBody("SYSTEM PROMPT", "second", true))
	c, err := SimulatedCache([]SimRequest{r1, r2})
	if err != nil {
		t.Fatal(err)
	}
	end := r1.Markers[0].End
	if c.Markers == nil || c.Markers.Source() != SourceCounted || !c.Markers.Equal(3) {
		t.Errorf("markers = %v", c.Markers)
	}
	if c.MarkedPrefixBytes == nil || c.MarkedPrefixBytes.Source() != SourceMeasuredBytes || !c.MarkedPrefixBytes.Equal(int64(end+r2.Markers[1].End)) {
		t.Errorf("marked prefix bytes = %v", c.MarkedPrefixBytes)
	}
	if c.SimulatedPrefixReuse == nil || !c.SimulatedPrefixReuse.Equal(int64(end)) {
		t.Errorf("simulated reuse = %v", c.SimulatedPrefixReuse)
	}
	if c.Reporting != nil {
		t.Error("a replay row says nothing about cache reporting")
	}
}
