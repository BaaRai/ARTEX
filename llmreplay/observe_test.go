package llmreplay

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- section measures

func TestMeasureRequestOpenAI(t *testing.T) {
	sys := map[string]any{"role": "system", "content": "SYS"}
	dev := map[string]any{"role": "developer", "content": "DEV"}
	user := map[string]any{"role": "user", "content": "hello there"}
	asst := map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "list_facts", "arguments": "{}"}}}}
	tool1 := map[string]any{"role": "tool", "tool_call_id": "c1", "content": "result one"}
	tool2 := map[string]any{"role": "tool", "tool_call_id": "c2", "content": "second result"}
	tools := []any{map[string]any{"type": "function", "function": map[string]any{"name": "list_facts", "parameters": map[string]any{"type": "object"}}}}
	body := mustJSON(map[string]any{"model": "m", "messages": []any{sys, dev, user, asst, tool1, tool2}, "tools": tools})
	got, err := MeasureRequest(dialectOpenAIChat, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := Sections{
		Total:       len(body),
		System:      len(mustJSON(sys)) + len(mustJSON(dev)),
		Messages:    len(mustJSON(user)) + len(mustJSON(asst)),
		ToolSchema:  len(mustJSON(tools)),
		ToolResults: len(mustJSON(tool1)) + len(mustJSON(tool2)),
	}
	if got != want {
		t.Fatalf("sections = %+v, want %+v", got, want)
	}
}

func TestMeasureRequestAnthropic(t *testing.T) {
	system := []any{map[string]any{"type": "text", "text": "SYSTEM"}}
	res := map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "a result"}
	m1 := map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "hi"}}}
	m2 := map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "list_facts", "input": map[string]any{}}}}
	m3 := map[string]any{"role": "user", "content": []any{res, map[string]any{"type": "text", "text": "more"}}}
	tools := []any{map[string]any{"name": "list_facts", "input_schema": map[string]any{"type": "object"}}}
	body := mustJSON(map[string]any{"model": "m", "max_tokens": 1, "system": system, "messages": []any{m1, m2, m3}, "tools": tools})
	got, err := MeasureRequest(dialectAnthropicMessages, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := Sections{
		Total:       len(body),
		System:      len(mustJSON(system)),
		Messages:    len(mustJSON(m1)) + len(mustJSON(m2)) + len(mustJSON(m3)) - len(mustJSON(res)),
		ToolSchema:  len(mustJSON(tools)),
		ToolResults: len(mustJSON(res)),
	}
	if got != want {
		t.Fatalf("sections = %+v, want %+v", got, want)
	}
	// A system prompt given as one string is measured too.
	body = mustJSON(map[string]any{"model": "m", "system": "just text", "messages": []any{m1}})
	if got, err = MeasureRequest(dialectAnthropicMessages, []byte(body)); err != nil || got.System != len(mustJSON("just text")) {
		t.Fatalf("string system: %+v %v", got, err)
	}
}

func TestMeasureRequestRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ dialect, body string }{
		"not JSON":            {dialectOpenAIChat, "{" + canary},
		"empty":               {dialectOpenAIChat, ""},
		"unknown dialect":     {"gemini", `{}`},
		"messages not a list": {dialectAnthropicMessages, `{"messages":"` + canary + `"}`},
	} {
		_, err := MeasureRequest(tc.dialect, []byte(tc.body))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), canary) {
			t.Errorf("%s: the error repeats the body: %v", name, err)
		}
	}
	got, err := MeasureRequest(dialectOpenAIChat, []byte(`{}`))
	if err != nil || got != (Sections{Total: 2}) {
		t.Errorf("an empty request object: %+v %v", got, err)
	}
}

// ---- the summary

func TestSummarizeGroupsByLaneAndSorts(t *testing.T) {
	ex := []Exchange{
		{Seq: 0, Lane: "beta", Step: 1, Status: 200, BodyBytes: 30, Dialect: "openai-chat", UsageMode: "scripted"},
		{Seq: 1, Lane: "", Step: -1, Status: StatusUnmatched, BodyBytes: 7, Dialect: "openai-chat", UsageMode: "scripted"},
		{Seq: 2, Lane: "alpha", Step: 0, Status: 200, BodyBytes: 10, Dialect: "openai-chat", UsageMode: "scripted", Usage: &StepUsage{Input: 5}},
		{Seq: 3, Lane: "beta", Step: 0, Status: 429, Fault: "http_status", BodyBytes: 20, Dialect: "openai-chat", UsageMode: "scripted"},
	}
	sum := Summarize(ex)
	var names []string
	for _, l := range sum.Lanes {
		names = append(names, l.Lane)
	}
	if got := strings.Join(names, ","); got != "alpha,beta,(unmatched),*" {
		t.Fatalf("lanes = %s", got)
	}
	if len(sum.Lanes) != 4 {
		t.Fatalf("%d lanes, want 4", len(sum.Lanes))
	}
	beta := sum.Lanes[1]
	if beta.Requests != 2 || beta.WireTotal != 50 || beta.WireMax != 30 || beta.Statuses["200"] != 1 || beta.Statuses["429"] != 1 || beta.Faults["http_status"] != 1 {
		t.Errorf("beta = %+v", beta)
	}
	if len(beta.Exchanges) != 2 || beta.Exchanges[0].Step != 0 || beta.Exchanges[1].Step != 1 {
		t.Errorf("exchanges are not sorted by step: %+v", beta.Exchanges)
	}
	total := sum.Lanes[3]
	if total.Requests != 4 || total.WireTotal != 67 || total.WireMax != 30 {
		t.Errorf("total = %+v", total)
	}
}

func TestSummaryDoesNotDependOnArrivalOrderOrConcurrency(t *testing.T) {
	var ref []byte
	run := func(label string, f func() *Server) {
		t.Helper()
		s := f()
		b, err := s.Summary().JSON()
		if err != nil {
			t.Fatal(err)
		}
		if ref == nil {
			ref = b
			return
		}
		if string(b) != string(ref) {
			t.Fatalf("%s: the summary changed:\n%s\n--- vs ---\n%s", label, b, ref)
		}
		s.CheckClean(t)
	}
	for seed := int64(0); seed < 20; seed++ {
		seed := seed
		run("sequential", func() *Server {
			s := newServer(t, reorderFixture())
			runSequential(t, s, randomOrder(rand.New(rand.NewSource(seed))))
			return s
		})
		run("concurrent", func() *Server {
			rng := rand.New(rand.NewSource(500 + seed))
			s := newServer(t, reorderFixture())
			runConcurrent(t, s, rng.Perm(len(reorderSessions)), rng)
			return s
		})
	}
	var again Summary
	if err := json.Unmarshal(ref, &again); err != nil {
		t.Fatalf("the canonical encoding does not decode: %v", err)
	}
	if b, err := again.JSON(); err != nil || string(b) != string(ref) {
		t.Errorf("the canonical encoding does not survive a round trip: %v", err)
	}
}

func TestSummaryHoldsNoStringTakenFromTheRequest(t *testing.T) {
	sum := Summarize([]Exchange{{Lane: "a", Step: 0, Status: 200, Dialect: "openai-chat", Model: canary + "-model", ToolNames: []string{canary + "-tool"}, Tools: 1, HeaderNames: []string{canary}}})
	b, err := sum.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), canary) {
		t.Fatalf("the summary holds a string of the request: %s", b)
	}
	e := sum.Lanes[0].Exchanges[0]
	if e.Tools != 1 || e.ModelBytes != len(canary+"-model") {
		t.Errorf("sizes and counts are kept: %+v", e)
	}
}

func TestSummaryDigestFollowsTheContent(t *testing.T) {
	a := Summarize([]Exchange{{Lane: "a", Step: 0, Status: 200, BodyBytes: 1}})
	b := Summarize([]Exchange{{Lane: "a", Step: 0, Status: 200, BodyBytes: 2}})
	a2 := Summarize([]Exchange{{Seq: 9, Lane: "a", Step: 0, Status: 200, BodyBytes: 1, HeaderNames: []string{"X-Anything"}}})
	if a.Digest() == b.Digest() {
		t.Error("different sizes, same digest")
	}
	if a.Digest() != a2.Digest() {
		t.Error("the arrival number and header names must not change the digest")
	}
	if len(a.Digest()) != 64 {
		t.Errorf("digest %q is not a hex SHA-256", a.Digest())
	}
}

// ---- no body, no header value

func TestObservationsAndReportsHoldNoBodyAndNoHeaderValue(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	hdr := map[string]string{"X-Session": "exp1-worker-i1", "Authorization": "Bearer " + canary, "X-Other": canary}
	// A matched request, an unmatched one and a malformed one, each carrying the canary.
	do(t, s, pathOpenAI, oaBody(false, "sys "+canary, "user "+canary+" MARK-BETA", "list_facts"), hdr)
	do(t, s, pathOpenAI, oaBody(false, "sys "+canary, "user "+canary+" nothing matches"), hdr)
	do(t, s, pathOpenAI, `{"model":"m","extra":"`+canary+`","messages":`, hdr)

	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) == 0 {
		t.Fatal("expected CheckClean to report the unmatched and rejected requests")
	}
	sum, err := s.Summary().JSON()
	if err != nil {
		t.Fatal(err)
	}
	usage, fixture, err := ObservedUsage(s.Exchanges()[:1], false)
	if err != nil {
		t.Fatal(err)
	}
	row := replayRow("B", func(r *Row) { r.ProviderUsage = usage; r.FixtureUsage = fixture })
	rowJSON, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.jsonl")
	if err := WriteReport(path, row, s.Summary()); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"summary": string(sum), "row": string(rowJSON), "report file": string(file),
		"CheckClean messages": strings.Join(tb.msgs, "\n"),
		"exchanges":           mustJSON(s.Exchanges()),
	} {
		if strings.Contains(text, canary) {
			t.Errorf("%s holds the canary", name)
		}
	}
}

// ---- usage cells: what the server put on the wire

func TestObservedUsageKeepsAbsentAndReportedZeroApart(t *testing.T) {
	lane := func(mode string) *Server {
		return newServer(t, fixtureDoc(`"openai-chat"`, mode, laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", ""))))
	}
	for mode, want := range map[string]Source{"absent": SourceAbsent, "reported_zero": SourceReportedZero} {
		s := lane(mode)
		do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
		do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1")) // the end-turn answer
		provider, fixture, err := ObservedUsage(s.Exchanges(), false)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		for name, c := range map[string]Count{"input": provider.Input, "output": provider.Output, "cache_read": provider.CacheRead, "cache_write": provider.CacheWrite} {
			if c.Source() != want || c.HasNumber() {
				t.Errorf("%s: provider_usage.%s = %s, want %s with no number", mode, name, c, want)
			}
		}
		if fixture != nil {
			t.Errorf("%s: a fixture_usage block was made", mode)
		}
	}
}

func TestObservedUsageForScriptedAndRecordedFixtures(t *testing.T) {
	ex := []Exchange{
		{Status: 200, UsageMode: "scripted", Usage: &StepUsage{Input: 10, Output: 2, CacheRead: 1, CacheWrite: 3}},
		{Status: 200, UsageMode: "scripted", Usage: &StepUsage{Input: 5, Output: 1}},
		{Status: 200, UsageMode: "scripted"}, // a step without numbers
		{Status: 429, Fault: "http_status", UsageMode: "scripted"},
	}
	provider, fixture, err := ObservedUsage(ex, false)
	if err != nil {
		t.Fatal(err)
	}
	if provider.Input.Source() != SourceAbsent || provider.Input.HasNumber() {
		t.Errorf("a hand-written fixture reports no provider tokens: %s", provider.Input)
	}
	if fixture == nil || fixture.Input.Source() != SourceFixtureScripted || !fixture.Input.Equal(15) || !fixture.Output.Equal(3) || !fixture.CacheRead.Equal(1) || !fixture.CacheWrite.Equal(3) {
		t.Errorf("fixture usage = %+v", fixture)
	}

	for i := range ex {
		ex[i].UsageMode = "recorded"
	}
	provider, fixture, err = ObservedUsage(ex, true)
	if err != nil {
		t.Fatal(err)
	}
	if provider.Input.Source() != SourceProviderReportedRecorded || !provider.Input.Equal(15) || !provider.CacheWrite.Equal(3) || fixture != nil {
		t.Errorf("recorded and applicable: %+v %+v", provider, fixture)
	}
	provider, _, err = ObservedUsage(ex, false)
	if err != nil {
		t.Fatal(err)
	}
	if provider.Input.Source() != SourceRecordedNotApplicable || provider.Input.HasNumber() {
		t.Errorf("recorded and not applicable: %s", provider.Input)
	}
}

func TestObservedUsageRefusals(t *testing.T) {
	if _, _, err := ObservedUsage(nil, false); err == nil {
		t.Error("no exchanges accepted")
	}
	mixed := []Exchange{{Status: 200, UsageMode: "scripted"}, {Status: 200, UsageMode: "absent"}}
	if _, _, err := ObservedUsage(mixed, false); err == nil {
		t.Error("exchanges of two usage modes accepted")
	}
	if _, _, err := ObservedUsage([]Exchange{{Status: 200, UsageMode: "bogus"}}, false); err == nil {
		t.Error("an unknown usage mode accepted")
	}
	// A server that said reported_zero but put a number or nothing on the wire contradicts itself.
	if _, _, err := ObservedUsage([]Exchange{{Status: 200, UsageMode: "reported_zero", Usage: &StepUsage{Input: 3}}}, false); err == nil {
		t.Error("reported_zero with a number accepted")
	}
	if _, _, err := ObservedUsage([]Exchange{{Status: 200, UsageMode: "reported_zero"}}, false); err == nil {
		t.Error("reported_zero without a usage object accepted")
	}
	if _, _, err := ObservedUsage([]Exchange{{Status: 200, UsageMode: "absent", Usage: &StepUsage{}}}, false); err == nil {
		t.Error("absent with a usage object accepted")
	}
}

func TestAnswered(t *testing.T) {
	if !(Exchange{Status: 200}).Answered() || (Exchange{Status: 200, Fault: "empty"}).Answered() || (Exchange{Status: 429}).Answered() || (Exchange{Status: 0}).Answered() {
		t.Error("Answered")
	}
}

// ---- section sizes on the exchanges

func TestExchangesCarryTheSectionSizes(t *testing.T) {
	oaTools := []any{map[string]any{"type": "function", "function": map[string]any{"name": "list_facts", "parameters": map[string]any{"type": "object"}}}}
	oa := mustJSON(map[string]any{"model": "m", "stream": false, "messages": []any{
		map[string]any{"role": "system", "content": "SYS-TEXT"},
		map[string]any{"role": "user", "content": "MARK-BETA"},
		map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "list_facts", "arguments": "{}"}}}},
		map[string]any{"role": "tool", "tool_call_id": "c1", "content": "result of the call"},
	}, "tools": oaTools})
	anTools := []any{map[string]any{"name": "list_facts", "input_schema": map[string]any{"type": "object"}}}
	an := mustJSON(map[string]any{"model": "m", "max_tokens": 10,
		"system": []any{map[string]any{"type": "text", "text": "SYS-TEXT"}},
		"messages": []any{
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "MARK-BETA"}}},
			map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "list_facts", "input": map[string]any{}}}},
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "result of the call"}}},
		}, "tools": anTools})
	for _, tc := range []struct{ name, dialect, path, body string }{
		{"openai", dialectOpenAIChat, pathOpenAI, oa},
		{"anthropic", dialectAnthropicMessages, pathAnthropic, an},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, laneFixture(`["openai-chat","anthropic-messages"]`))
			if rec := do(t, s, tc.path, tc.body, session("exp1-worker-i1")); rec.Code != 200 {
				t.Fatalf("status %d", rec.Code)
			}
			want, err := MeasureRequest(tc.dialect, []byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if want.System == 0 || want.Messages == 0 || want.ToolSchema == 0 || want.ToolResults == 0 {
				t.Fatalf("the request must have a size in every section: %+v", want)
			}
			ex := s.Exchanges()
			if len(ex) != 1 || ex[0].Sections != want {
				t.Fatalf("exchange sections = %+v, want %+v", ex, want)
			}
			if ex[0].Sections.Total != ex[0].BodyBytes {
				t.Fatalf("section total %d != body bytes %d", ex[0].Sections.Total, ex[0].BodyBytes)
			}
		})
	}
}

// A body the sizes cannot be read from is refused and counted, not answered
// with zero sizes.
func TestARequestWhoseSectionsCannotBeMeasuredIsRejected(t *testing.T) {
	s := newServer(t, laneFixture(`"anthropic-messages"`))
	body := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":["` + canary + `"]}]}`
	rec := do(t, s, pathAnthropic, body, session("exp1-worker-i1"))
	if rec.Code != 400 {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	if strings.Contains(respBody(t, rec), canary) {
		t.Fatal("the answer repeats the body")
	}
	if c := s.Counts(); c.Rejected != 1 || c.Matched != 0 {
		t.Fatalf("counts = %+v", c)
	}
}
