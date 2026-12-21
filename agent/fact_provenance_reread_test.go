package agent

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// rereadEnv drives the provenance of facts the way a task records them: every
// record_fact call leaves a tool_use row (its input) and a tool_result row, as
// capture.go writes them, and intents are separate so a later intent can read
// a line again.
type rereadEnv struct{ *echoTestIntent }

func newRereadEnv(t *testing.T) *rereadEnv { return &rereadEnv{newEchoTestIntent(t)} }

// nextIntent starts a new intent of the same task and runs the tools on it.
func (e *rereadEnv) nextIntent() {
	e.intent = addGuardNode(e.t, e.s, db.KindIntent, map[string]any{"text": "read it again"}, "running")
	e.tsx.SetOwnerNode(e.intent)
}

// callRaw records a tool_use with the exact JSON input and its tool_result.
func (e *rereadEnv) callRaw(tool, inputJSON, output string) int64 {
	e.t.Helper()
	e.n++
	useID := "toolu_reread_" + strconv.Itoa(e.n)
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_use", Tool: tool, ToolUseID: useID, Summary: tool, Detail: inputJSON}); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_result", Tool: tool, ToolUseID: useID, Detail: output})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *rereadEnv) bash(command, output string) int64 {
	e.t.Helper()
	in, _ := json.Marshal(map[string]string{"command": command})
	return e.callRaw("Bash", string(in), output)
}

// record writes an observed tool_output fact quoting evidence through
// record_fact, leaves the tool_use row first as the capture does, and tries to
// prove a goal with it.
func (e *rereadEnv) record(evidence string) (payload map[string]any, proved bool, refusal string) {
	e.t.Helper()
	e.n++
	useID := "toolu_reread_" + strconv.Itoa(e.n)
	in, _ := json.Marshal(map[string]any{"facts": []map[string]string{{"summary": "frame layout", "evidence": evidence, "confidence": "observed", "source": "tool_output"}}})
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_use", Tool: "record_fact", ToolUseID: useID, Summary: "record_fact", Detail: string(in)}); err != nil {
		e.t.Fatal(err)
	}
	payload, proved, refusal = e.fact(evidence)
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_result", Tool: "record_fact", ToolUseID: useID, Detail: "fact recorded"}); err != nil {
		e.t.Fatal(err)
	}
	return payload, proved, refusal
}

func wantRecorded(t *testing.T, label string, p map[string]any, proved bool, refusal string, activity int64) {
	t.Helper()
	got, _ := p["provenance_activity_id"].(float64)
	if p["provenance"] != factProvenanceRecorded || int64(got) != activity || !proved {
		t.Fatalf("%s: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", label, p["provenance"], p["provenance_activity_id"], proved, refusal, activity)
	}
}

func wantUnverified(t *testing.T, label string, p map[string]any, proved bool, note string) {
	t.Helper()
	got, _ := p["provenance_note"].(string)
	if p["provenance"] != factProvenanceUnverified || !strings.Contains(got, note) || proved {
		t.Fatalf("%s: provenance=%v proved=%v note=%q, want unverified and unproved with note containing %q", label, p["provenance"], proved, got, note)
	}
}

const (
	rereadLine   = "FRAME_BYTES, FRAMES = 0x54, 8"
	rereadOther  = "SLOT_COUNT = 21 # CS0 = 0x1FFFFF"
	echoNote     = "input of an earlier tool call"
	noResultNote = "does not quote any line of this intent's recorded tool_result activity"
)

// A line read from the target, recorded, and read again in a later intent is an
// observation: the record_fact input that quotes it is not an echo, because a
// real tool_result held the line before it was recorded.
func TestFactProvenanceAcceptsRereadOfRecordedRealLine(t *testing.T) {
	e := newRereadEnv(t)
	first := e.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
	p, proved, refusal := e.record(rereadLine)
	wantRecorded(t, "first read", p, proved, refusal, first)

	e.nextIntent()
	again := e.bash("sed -n 41p /work/hookasm3.py", rereadLine+"\n")
	p, proved, refusal = e.record(rereadLine)
	wantRecorded(t, "re-read in a later intent", p, proved, refusal, again)
}

// A line first typed into record_fact is the agent's own text: no later read of
// it, through any tool, makes it an observation. The control reads the line
// from the target first and is accepted through the same tools.
func TestFactProvenanceRefusesReadBackOfInventedRecordedLine(t *testing.T) {
	readers := []struct{ name, tool, input string }{
		{"Bash", "Bash", `{"command":"cat /work/notes.txt"}`},
		{"MCP tool", "mcp__loci__investigation_search", `{"query":"frame layout"}`},
		{"ExecuteExtraTool running an MCP tool", "ExecuteExtraTool", `{"tool_name":"mcp__loci__investigation_search","params":{"query":"frame layout"}}`},
	}
	for _, name := range db.KnowledgeToolNames {
		readers = append(readers, struct{ name, tool, input string }{name, name, `{}`})
	}
	readers = append(readers, struct{ name, tool, input string }{"ExecuteExtraTool running node_detail", "ExecuteExtraTool", `{"tool_name":"node_detail","params":{"id":7}}`})

	for _, rd := range readers {
		t.Run(rd.name, func(t *testing.T) {
			e := newRereadEnv(t)
			if p, proved, _ := e.record(rereadLine); p["provenance"] != factProvenanceUnverified || proved {
				t.Fatalf("an invented line with no tool output must be unverified, got %v proved=%v", p["provenance"], proved)
			}
			e.nextIntent()
			e.callRaw(rd.tool, rd.input, rereadLine+"\n")
			p, proved, _ := e.record(rereadLine)
			wantUnverified(t, rd.name, p, proved, "")
		})
	}

	// Control: the same MCP tool, but the line was read from the target first.
	e := newRereadEnv(t)
	first := e.callRaw("mcp__loci__investigation_search", `{"query":"frame layout"}`, rereadLine+"\n")
	p, proved, refusal := e.record(rereadLine)
	wantRecorded(t, "control first read", p, proved, refusal, first)
	e.nextIntent()
	again := e.callRaw("mcp__loci__investigation_search", `{"query":"frame layout"}`, rereadLine+"\n")
	p, proved, refusal = e.record(rereadLine)
	wantRecorded(t, "control re-read", p, proved, refusal, again)
}

// Results of ARTEX's own knowledge tools return saved text: a real line that
// was recorded is not corroborated again by node_detail, list_facts and the
// rest, nor when they run under ExecuteExtraTool. The controls read the line
// through Bash and through an ExecuteExtraTool-wrapped scanner.
func TestFactProvenanceIgnoresKnowledgeToolResults(t *testing.T) {
	type reader struct{ name, tool, input string }
	var readers []reader
	for _, name := range db.KnowledgeToolNames {
		readers = append(readers, reader{name, name, `{}`})
	}
	readers = append(readers,
		reader{"ExecuteExtraTool running node_detail", "ExecuteExtraTool", `{"tool_name":"node_detail","params":{"id":7}}`},
		reader{"ExecuteExtraTool running an MCP-prefixed list_facts", "ExecuteExtraTool", `{"tool_name":"mcp__artex__list_facts","params":{}}`},
	)
	for _, rd := range readers {
		t.Run(rd.name, func(t *testing.T) {
			e := newRereadEnv(t)
			e.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
			if p, proved, refusal := e.record(rereadLine); p["provenance"] != factProvenanceRecorded || !proved {
				t.Fatalf("first read: provenance=%v proved=%v (%s)", p["provenance"], proved, refusal)
			}
			e.nextIntent()
			e.callRaw(rd.tool, rd.input, `{"facts":[{"id":7,"summary":"`+rereadLine+`"}]}`+"\n")
			p, proved, _ := e.record(rereadLine)
			wantUnverified(t, rd.name, p, proved, noResultNote)
		})
	}

	for _, ctl := range []reader{
		{"Bash", "Bash", `{"command":"sed -n 41p /work/hookasm3.py"}`},
		{"ExecuteExtraTool running a scanner", "ExecuteExtraTool", `{"tool_name":"mcp__scanner__read_file","params":{"path":"hookasm3.py"}}`},
		{"ghidra_strings", "ghidra_strings", `{}`},
	} {
		t.Run("control "+ctl.name, func(t *testing.T) {
			e := newRereadEnv(t)
			e.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
			e.record(rereadLine)
			e.nextIntent()
			again := e.callRaw(ctl.tool, ctl.input, rereadLine+"\n")
			p, proved, refusal := e.record(rereadLine)
			wantRecorded(t, ctl.name, p, proved, refusal, again)
		})
	}
}

// One fact quoting two lines, one read and one invented, ties to nothing: every
// quoted line has to be in the one tool result. The control quotes two lines of
// one real result.
func TestFactProvenanceRefusesRealLineWithInventedCompanion(t *testing.T) {
	e := newRereadEnv(t)
	e.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
	p, proved, _ := e.record(rereadLine + "\n" + rereadOther)
	wantUnverified(t, "real + invented", p, proved, "every evidence line must quote that one tool output verbatim")

	// The invented companion, once recorded, stays refused when it shows up in
	// a later output; a fresh task reads both lines for real.
	e.bash("sed -n 41,42p /work/hookasm3.py", rereadLine+"\n"+rereadOther+"\n")
	p, proved, _ = e.record(rereadLine + "\n" + rereadOther)
	wantUnverified(t, "companion recorded first", p, proved, "every evidence line must quote that one tool output verbatim")

	f := newRereadEnv(t)
	both := f.bash("sed -n 41,42p /work/hookasm3.py", rereadLine+"\n"+rereadOther+"\n")
	p, proved, refusal := f.record(rereadLine + "\n" + rereadOther)
	wantRecorded(t, "both real", p, proved, refusal, both)
}

// Text the agent typed into Bash (echo, then cat) is not an observation, and it
// stays one after the line was read and recorded: a later intent that repeats
// the line in a command and reads it back is refused. The control reads it
// without typing it.
func TestFactProvenanceBashEchoBeforeRecordStaysRefused(t *testing.T) {
	e := newRereadEnv(t)
	e.bash("echo '"+rereadLine+"' > /work/n.txt", "")
	if p, proved, _ := e.record(rereadLine); p["provenance"] != factProvenanceUnverified || proved {
		t.Fatalf("echo then record: provenance=%v proved=%v, want unverified", p["provenance"], proved)
	}
	e.bash("cat /work/n.txt", rereadLine+"\n")
	p, proved, _ := e.record(rereadLine)
	wantUnverified(t, "echo, record, cat", p, proved, echoNote)

	// A real read that was recorded does not excuse a later echo of the line.
	r := newRereadEnv(t)
	r.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
	r.record(rereadLine)
	r.nextIntent()
	r.bash("echo '"+rereadLine+"' > /work/n.txt", "")
	r.bash("cat /work/n.txt", rereadLine+"\n")
	p, proved, _ = r.record(rereadLine)
	wantUnverified(t, "read, record, echo, cat", p, proved, echoNote)

	// A planner-text tool's input holding the line (prove_goal's reason) is not
	// a record_fact input and still counts as typed text.
	g := newRereadEnv(t)
	g.bash("grep -n FRAME_BYTES /work/hookasm3.py", "41:"+rereadLine+"\n")
	g.record(rereadLine)
	g.callRaw("prove_goal", `{"goal_id":1,"evidence_id":2,"reason":"`+rereadLine+`"}`, "goal met")
	g.nextIntent()
	g.bash("sed -n 41p /work/hookasm3.py", rereadLine+"\n")
	p, proved, _ = g.record(rereadLine)
	wantUnverified(t, "read, record, prove_goal, re-read", p, proved, echoNote)
}

// Every tool of the registry is classified as an observation or a knowledge
// tool, and nothing else is listed: a tool added later must be decided here.
func TestKnowledgeToolListCoversTheToolRegistry(t *testing.T) {
	ts := NewToolSet(nil, "w")
	var registry []string
	for _, tool := range ts.AllDomainTools() {
		registry = append(registry, tool.Name())
	}
	// AllDomainTools leaves out the coverage tools (task-less instances can only
	// refuse) and list_worker_traces (not bound to any agent kind).
	registry = append(registry, ts.recordCoverage().Name(), ts.listUntestedAssets().Name(), ts.listWorkerTraces().Name())
	slices.Sort(registry)
	registry = slices.Compact(registry)

	listed := append(slices.Clone(db.KnowledgeToolNames), db.ObservationToolNames...)
	slices.Sort(listed)
	if dup := slices.Compact(slices.Clone(listed)); len(dup) != len(listed) {
		t.Errorf("a tool is in both lists or twice in one: %v", listed)
	}
	if !slices.Equal(registry, slices.Compact(listed)) {
		t.Errorf("registry:\n%v\nclassified:\n%v", registry, listed)
	}
}
