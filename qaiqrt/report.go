package qaiqrt

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

func MarkdownReport(g *Graph, run *RunResult) string {
	var b strings.Builder
	b.WriteString("# QUARTEX-QRT Crypto Migration Report\n\n")
	fmt.Fprintf(&b, "Generated: %s\n\n", time.Now().UTC().Format(time.RFC3339))
	if g == nil {
		b.WriteString("No graph was supplied.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Task: %d | Graph: %d | Scope assets: %d | Crypto score: %.0f/100\n\n",
		g.TaskID, g.ID, len(g.Scope.AssetIDs), g.Summary.Score)
	b.WriteString("## Executive summary\n\n")
	fmt.Fprintf(&b, "The evidence graph contains %d observation/asset nodes, %d scoped assets, %d quantum-relevant algorithm nodes (%d critical, %d high) and %d relationships. ",
		g.Summary.Observations, g.Summary.Assets, g.Summary.Algorithms, g.Summary.Critical, g.Summary.High, len(g.Edges))
	if run != nil {
		fmt.Fprintf(&b, "Optimization used %s/%s and selected %d of %d migration candidates. ",
			run.Solver, run.Mode, len(run.Selected), len(run.Candidates))
		if run.Warning != "" {
			fmt.Fprintf(&b, "Solver note: %s. ", run.Warning)
		}
	}
	b.WriteString("All recommendations remain inside the authorized asset scope and require normal approval gates before execution.\n\n")

	b.WriteString("## Harvest-now, decrypt-later exposure\n\n")
	algs := algorithmNodes(g)
	if len(algs) == 0 {
		b.WriteString("No classical public-key or quantum-weak primitive was identified in the supplied evidence.\n\n")
	} else {
		b.WriteString("| Primitive | Severity | Quantum impact | Affected assets | Replacement | Score |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, n := range algs {
			p := n.PQC[0]
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %.0f |\n",
				escapeCell(p.Algorithm), p.Severity, p.QuantumImpact, escapeCell(assetLabel(n.AssetIDs)), escapeCell(p.Replacement), n.Score)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Prioritized migration plan\n\n")
	if run == nil || len(run.Candidates) == 0 {
		b.WriteString("No optimization run is attached to this graph.\n\n")
	} else {
		cands := append([]Candidate(nil), run.Candidates...)
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].Selected != cands[j].Selected {
				return cands[i].Selected
			}
			return cands[i].Score > cands[j].Score
		})
		b.WriteString("| # | Selected | Candidate | Benefit | Cost | Score | Priority |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for i, c := range cands {
			fmt.Fprintf(&b, "| %d | %t | %s | %.1f | %.1f | %.1f | %d |\n",
				i+1, c.Selected, escapeCell(c.Title), c.Benefit, c.Cost, c.Score, c.Priority)
		}
		b.WriteString("\n")
		for _, c := range cands {
			if !c.Selected {
				continue
			}
			fmt.Fprintf(&b, "- **%s**: %s Evidence: %s\n", c.Title, c.Summary, formatRefs(c.Evidence))
		}
		b.WriteString("\n")
	}

	b.WriteString("## NIST alignment\n\n")
	seen := map[string]bool{}
	for _, n := range algs {
		p := n.PQC[0]
		for _, s := range nistMapping(p) {
			if seen[s] {
				continue
			}
			seen[s] = true
			fmt.Fprintf(&b, "- **%s** → %s (%s)\n", s, p.Replacement, p.Algorithm)
		}
	}
	b.WriteString("\n")

	b.WriteString("## Evidence ledger\n\n")
	for _, k := range sortedNodeKeys(g.Nodes) {
		n := g.Nodes[k]
		if n.Kind != NodeEvidence || len(n.Evidence) == 0 {
			continue
		}
		fmt.Fprintf(&b, "- **%s** (%s): %s\n", n.Label, k, formatRefs(n.Evidence))
	}
	b.WriteString("\n")

	b.WriteString("## Proposed planner intents\n\n")
	if run == nil {
		b.WriteString("Run qaiqrt_optimize first to derive intents.\n\n")
	} else {
		for _, c := range run.Candidates {
			if !c.Selected {
				continue
			}
			fmt.Fprintf(&b, "- %s (priority %d; assets: %s)\n", c.Intent, c.Priority, escapeCell(assetLabel(c.AssetIDs)))
		}
		b.WriteString("\nIntent creation is a separate, explicitly confirmed action and still passes asset interception and target-approval checks.\n\n")
	}
	return b.String()
}

func algorithmNodes(g *Graph) []*Node {
	var out []*Node
	for _, k := range sortedNodeKeys(g.Nodes) {
		n := g.Nodes[k]
		if n.Kind == NodeAlgorithm && len(n.PQC) > 0 {
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

func formatRefs(refs []EvidenceRef) string {
	if len(refs) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		parts = append(parts, fmt.Sprintf("%s:%s", r.Kind, r.Value))
	}
	return escapeCell(strings.Join(parts, ", "))
}

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
