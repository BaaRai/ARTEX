package agent

import (
	"os"
	"testing"

	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmreplay"
)

// Under go test the tool isolation of the product is off, so a scripted Grep would let the SDK
// run an npm install of ripgrep from the network. An init function sets the guard before any test
// of this package starts, whichever of them runs first.
func init() {
	if err := os.Setenv("NORMA_RIPGREP_NO_INSTALL", "1"); err != nil {
		panic(err)
	}
}

func TestScenarioRipgrepInstallIsOff(t *testing.T) {
	if os.Getenv("NORMA_RIPGREP_NO_INSTALL") == "" {
		t.Fatal("NORMA_RIPGREP_NO_INSTALL is not set: a scripted Grep could install ripgrep from the network")
	}
}

// memoFixture is a summary lane that answers twice, so a second request would
// find an answer and show up in the count instead of failing the run.
const memoFixture = `{"schema":"artex.llmreplay/v1","id":"compaction-memo","description":"summary lane for the memo count",
"provenance":{"kind":"synthetic"},"dialect":"openai-chat","usage":{"mode":"absent"},
"lanes":[{"name":"compactor","match":{"session_role":"compactor","tools_absent":true},"per_session":false,"on_exhausted":"fail",
"steps":[{"respond":{"text":"summary with source references","stop":"end_turn"}},{"respond":{"text":"summary with source references","stop":"end_turn"}}]}]}`

// The memo's whole effect is a request that does not happen, so it is counted
// where requests are visible: at the wire of the replay server, through the
// provider ARTEX builds from a profile. In a running task a memo return needs
// two planner rounds a minute apart on an unchanged block; compress() called
// twice shows the same decision at once.
func TestScenarioCompactionMemoCountsWireRequests(t *testing.T) {
	for _, tc := range []struct {
		name        string
		memo        string
		wire        int
		calls, hits int
	}{
		{name: "memo off asks twice", memo: "", wire: 2, calls: 2, hits: 0},
		{name: "memo on asks once", memo: "1", wire: 1, calls: 1, hits: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_COMPACTION_MEMO", tc.memo)
			fx, err := llmreplay.Load([]byte(memoFixture))
			if err != nil {
				t.Fatal(err)
			}
			if vs := llmreplay.Lint(fx); len(vs) > 0 {
				t.Fatalf("fixture is not safe: %v", &llmreplay.LintError{Violations: vs})
			}
			srv, err := llmreplay.New(llmreplay.Config{Fixture: fx, SessionHeader: llmreplay.DefaultSessionHeader})
			if err != nil {
				t.Fatal(err)
			}
			addr, err := srv.Listen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := srv.Close(); err != nil {
					t.Errorf("replay server: %v", err)
				}
				srv.CheckClean(t)
			})
			cfg := ConfigFrom("ollama", "replay-model", "http://"+addr.String(), "", "")
			cfg.SessionHeaderKey = llmreplay.DefaultSessionHeader
			prov, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			c := NewCompactor(prov, "replay-model")
			g := newColdGraph([]cgNode{intent(1, "done"), fact(2)}, []cgEdge{yields(1, 2)})
			nodes := map[int64]*db.Node{
				1: {ID: 1, Kind: db.KindIntent, State: "done", Payload: []byte(`{"summary":"source"}`)},
				2: {ID: 2, Kind: db.KindFact, Payload: []byte(`{"summary":"negative","confidence":"observed"}`)},
			}
			ctx := transcript.WithSessionID(t.Context(), "exp1-compactor")
			for range 2 {
				if _, err := c.compress(ctx, g, block{Members: []int64{1, 2}}, nodes); err != nil {
					t.Fatal(err)
				}
			}
			if got := len(srv.Exchanges()); got != tc.wire {
				t.Errorf("%d requests reached the wire, want %d", got, tc.wire)
			}
			for _, ex := range srv.Exchanges() {
				if ex.Lane != "compactor" || ex.Tools != 0 || ex.Stream {
					t.Errorf("request on lane %q with %d tools, stream %v: want the tool-less summary call without a stream", ex.Lane, ex.Tools, ex.Stream)
				}
			}
			if calls, hits := c.SummaryStats(); calls != tc.calls || hits != tc.hits {
				t.Errorf("provider calls %d and memo hits %d, want %d and %d", calls, hits, tc.calls, tc.hits)
			}
		})
	}
}
