package replaytest

import (
	"strconv"
	"testing"
	"time"
)

// A large graph is thousands of facts, hundreds of findings and thousands of assets
// in one task. The compact launch must stay under its ceiling however large the graph
// is; the legacy launch is only reported, because the legacy launch is not capped by
// any rule of this suite.

const (
	largeFacts    = 5000
	largeFindings = 500
	largeAssets   = 2000
)

// seedLargeGraph fills the task with the sizes above, on top of its one intent.
func seedLargeGraph(r *rig, g *graph) {
	r.t.Helper()
	start := time.Now()
	// The rows are written by one statement per kind, not by the store's one
	// transaction per row: 7,500 transactions would take most of the scenario's time. The
	// columns are those the store fills (kind, payload, state, origin; type, domain, tasks).
	if _, err := r.d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
SELECT $1, 'fact', json_build_object('summary', 'fact ' || n || ' ' || repeat('s', 240), 'detail', repeat('detail line' || chr(10), 40), 'confidence', 'observed')::jsonb, 0, 'confirmed', 'fixture'
FROM generate_series(1, $2) AS n`, g.task.ExplorationID, largeFacts); err != nil {
		r.t.Fatalf("seed the facts: %v", err)
	}
	if _, err := r.d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
SELECT $1, 'finding', json_build_object('summary', 'finding ' || n)::jsonb, 0, 'confirmed', 'fixture'
FROM generate_series(1, $2) AS n`, g.task.ExplorationID, largeFindings); err != nil {
		r.t.Fatalf("seed the finding nodes: %v", err)
	}
	if _, err := r.d.Exec(`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
SELECT $1, id, 'info', 'finding ' || id, 'low', 'finding ' || id || ' ' || repeat('f', 200), 'evidence of the finding', 'fixture', '[]'
FROM exploration_nodes WHERE exploration_id = $2 AND kind = 'finding' AND origin = 'fixture'`, g.task.ID, g.task.ExplorationID); err != nil {
		r.t.Fatalf("seed the findings: %v", err)
	}
	// The names carry the task id, and the assets are removed when the test ends: the
	// deletion of a task leaves assets that were written by a statement of their own.
	if _, err := r.d.Exec(`INSERT INTO assets(type, domain, root_domain, task_ids)
SELECT 'subdomain', 'h' || n || '.t' || $3::text || '.large.test', 't' || $3::text || '.large.test', ARRAY[$1::bigint] FROM generate_series(1, $2) AS n`, g.task.ID, largeAssets, strconv.FormatInt(g.task.ID, 10)); err != nil {
		r.t.Fatalf("seed the assets: %v", err)
	}
	r.t.Cleanup(func() {
		if _, err := r.d.Exec(`DELETE FROM assets WHERE task_ids = ARRAY[$1::bigint]`, g.task.ID); err != nil {
			r.t.Errorf("remove the assets: %v", err)
		}
	})
	r.t.Logf("seeded %d facts, %d findings and %d assets in %v", largeFacts, largeFindings, largeAssets, time.Since(start).Round(time.Millisecond))
}

// countSeeded reads back what the graph holds, so the scenario is the size it says.
func countSeeded(r *rig, g *graph) (facts, findings, assets int) {
	r.t.Helper()
	if err := r.d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='fixture'`, g.task.ExplorationID).Scan(&facts); err != nil {
		r.t.Fatal(err)
	}
	if err := r.d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, g.task.ID).Scan(&findings); err != nil {
		r.t.Fatal(err)
	}
	assets, err := r.d.Assets().CountByTask(g.task.ID, "")
	if err != nil {
		r.t.Fatal(err)
	}
	return facts, findings, assets
}

// largeGraphPlannerCeiling is the most a planner round may send on the large graph:
// the snapshot is bounded by the host, not by the size of the graph (measured 56.7 KB,
// 58.3 KB with the flag that adds paging text, on 5,000 facts; 61.9 KB on the 400-fact
// graph of the variant table, which has more open intents).
const largeGraphPlannerCeiling = 63000

func TestScenarioLargeGraphCompactStaysUnderItsCeilingLegacyIsReported(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("large graph goal", markerAlpha+" assigned intent")
	seedLargeGraph(r, g)
	if f, fi, a := countSeeded(r, g); f != largeFacts || fi != largeFindings || a < largeAssets {
		t.Fatalf("the graph holds %d facts, %d findings and %d assets, want %d, %d and at least %d", f, fi, a, largeFacts, largeFindings, largeAssets)
	}
	sd := &seeds{g: g}
	doc := func(*seeds) string { return trackedFixture(t, "large-graph") }
	worker := scenario{id: "scenario-large-graph", a: ollamaStream, doc: doc}
	planner := scenario{id: "scenario-large-graph", a: ollamaStream, planner: true, doc: doc}
	byVariant := map[string]*observation{}
	earlier := 0
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			o := observe(r.sub(t), sd, worker, v)
			o.usage, earlier = o.usage[earlier:], len(o.usage)
			if o.counts.Unmatched != 0 || len(o.reqs) != 2 {
				t.Fatalf("worker: unmatched %d, requests %d", o.counts.Unmatched, len(o.reqs))
			}
			byVariant[v.name] = o
			p := observe(r.sub(t), sd, planner, v)
			p.usage, earlier = p.usage[earlier:], len(p.usage)
			if p.counts.Unmatched != 0 || len(p.reqs) != 2 {
				t.Fatalf("planner: unmatched %d, requests %d", p.counts.Unmatched, len(p.reqs))
			}
			for i, rq := range p.reqs {
				if rq.BodyBytes > largeGraphPlannerCeiling {
					t.Errorf("planner round %d under %s sent %d bytes, above its ceiling of %d on the large graph", i, v.name, rq.BodyBytes, largeGraphPlannerCeiling)
				}
			}
			m := o.reqs[0].Sections
			t.Logf("%s: worker launch %d message bytes, request %d bytes; planner round %d bytes", v.name, m.Messages, o.reqs[0].BodyBytes, p.reqs[0].BodyBytes)
			// The rows of the run carry the wire bytes of the lane: reported for every variant.
			for _, row := range o.rows(t) {
				if row.Lane == "worker-alpha" && (row.Bytes.Wire == nil || !row.Bytes.Wire.Messages.HasNumber()) {
					t.Errorf("%s: the report row has no wire message bytes", v.name)
				}
			}
		})
	}
	if t.Failed() {
		return
	}
	b := byVariant["B"]
	assertC1(t, b, byVariant["C1"], true)
	assertC1(t, b, byVariant["C-all"], false)
	n := normaliser{dirs: []string{r.dir}}
	identical(t, "the worker on the large graph under C3 (the flag concerns the Messages dialect only)", n, b, byVariant["C3"])
	identical(t, "the worker on the large graph under C4", n, b, byVariant["C4"])
	// The legacy launch is reported and not capped: it is the larger of the two, and
	// this suite sets no ceiling for it.
	if legacy, compact := b.reqs[0].Sections.Messages, byVariant["C1"].reqs[0].Sections.Messages; legacy <= compact {
		t.Errorf("the legacy launch (%d bytes) is not larger than the compact one (%d)", legacy, compact)
	}
}
