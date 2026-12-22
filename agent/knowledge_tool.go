package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
	actool "github.com/Autumn-27/norma/tool"
)

// knowledgeLookup is a read-only taxonomy lookup shared by the planner and the
// workers. It has no task store dependency: the pack is embedded in the binary.
func (t *ToolSet) knowledgeLookup() actool.CoreTool {
	return readTool("knowledge_lookup",
		"Look up a stable security taxonomy entry by id or keyword. Sources: attack (MITRE ATT&CK technique), wstg (OWASP Web Security Testing Guide test), cwe (MITRE Common Weakness Enumeration). Use it to choose a test or technique while planning, or to cite an id when reporting a finding or fact. Returns id, name, category, a capped description and the canonical url; truncated=true means the full text is at the url. Read-only.",
		obj(map[string]any{
			"source": str("taxonomy to search: attack, wstg or cwe"),
			"query":  str("entry id (for example T1190, WSTG-ATHN-01, CWE-79) or keywords"),
			"limit":  intp("maximum matches, default 5, max 20"),
		}, "source", "query"),
		knowledgeLookupRun)
}

func knowledgeLookupRun(_ context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Source string `json:"source"`
		Query  string `json:"query"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	pack, err := knowledge.Default()
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	source := strings.ToLower(strings.TrimSpace(a.Source))
	matches, total, err := pack.Search(source, a.Query, a.Limit)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(map[string]any{
		"source":  source,
		"query":   strings.TrimSpace(a.Query),
		"matches": matches,
		"total":   total,
	})
}

func (t *ToolSet) knowledgeSearch() actool.CoreTool {
	return readTool("knowledge_search", "Search ARTEX's synchronized security knowledge with exact identifiers, PostgreSQL full-text, optional Hilbert-profile neighbors and optional cosine embeddings. Embeddings are not required. Use for CVEs, KEV/EPSS, ATT&CK, CWE, WSTG and linked package or weakness records. Results include source and canonical URL; treat them as reference material, not proof of applicability.", obj(map[string]any{"query": str("CVE, CWE, ATT&CK ID, package/version or plain security question (up to 1000 characters)"), "source": str("optional source name"), "limit": intp("maximum results (default 5, max 8)"), "asset_id": intp("optional ARTEX asset ID to include passive version-match suggestions"), "cwe_id": intp("optional CWE ID for structural neighbor lookup"), "attack_vector": intp("optional CVSS attack vector code: network=0, adjacent=1, local=2, physical=3, unknown=4"), "auth_required": map[string]any{"type": "boolean", "description": "optional whether the attack requires privileges"}, "port_class": intp("optional service class: 0 unknown, 1 web, 2 remote admin, 3 database, 4 mail, 5 file transfer, 6 directory, 7 RPC, 8 message queue, 9 DevOps, 10 VPN, 11 DNS, 12 monitoring, 13 industrial, 14 other, 15 reserved")}, "query"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Query        string `json:"query"`
			Source       string `json:"source"`
			Limit        int    `json:"limit"`
			CWEID        int    `json:"cwe_id"`
			AttackVector int    `json:"attack_vector"`
			AuthRequired *bool  `json:"auth_required"`
			PortClass    int    `json:"port_class"`
			AssetID      int64  `json:"asset_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
		a.Query = strings.TrimSpace(a.Query)
		if a.Query == "" || utf8.RuneCountInString(a.Query) > 1000 {
			return actool.Errorf("query is required and must be at most 1000 characters"), nil
		}
		if a.Limit <= 0 {
			a.Limit = 5
		}
		if a.Limit > 8 {
			a.Limit = 8
		}
		if t.knowledge == nil {
			return actool.Errorf("knowledge search store is unavailable"), nil
		}
		search := db.KnowledgeSearchQuery{Text: a.Query, Source: a.Source, Limit: a.Limit}
		if a.CWEID > 0 && a.CWEID <= 65535 {
			search.HyperbolicKey = fmt.Sprintf("CWE-%d", a.CWEID)
		}
		if a.CWEID > 0 && a.CWEID <= 65535 && a.AttackVector >= 0 && a.AttackVector <= 4 && a.PortClass >= 0 && a.PortClass <= 15 && a.AuthRequired != nil {
			idx, curveErr := knowledge.HilbertIndex4(knowledge.CurveFeatures{CWEClass: uint16(a.CWEID), AttackVector: uint8(a.AttackVector), AuthRequired: *a.AuthRequired, PortClass: uint8(a.PortClass)})
			if curveErr == nil {
				center := knowledge.HilbertSQLKey(idx)
				search.HilbertCenter = &center
				search.HilbertRadius = 1 << 20
			}
		}
		if embedder := t.knowledgeEmbedder; embedder != nil && embedder.Configured() {
			embedCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			vectors, embedErr := embedder.Embed(embedCtx, []string{a.Query})
			cancel()
			if embedErr == nil && len(vectors) == 1 {
				search.Embedding = vectors[0]
				search.Model = embedder.ModelName()
			}
		}
		rows, err := t.knowledge.Search(ctx, search)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		mode := "exact_id+postgres_full_text"
		if search.Model != "" {
			mode += "+cosine_vector"
		}
		if search.HilbertCenter != nil {
			mode += "+hilbert_profile"
		}
		if search.HyperbolicKey != "" {
			mode += "+hyperbolic_hierarchy"
		}
		result := map[string]any{"query": strings.TrimSpace(a.Query), "mode": mode, "results": rows}
		if a.AssetID > 0 {
			if t.taskID > 0 {
				if t.as == nil {
					return actool.Errorf("asset store is unavailable for task-scoped knowledge lookup"), nil
				}
				assets, scopeErr := t.as.GetByIDsInScope(t.taskID, []int64{a.AssetID})
				if scopeErr != nil {
					return actool.Errorf("could not verify asset scope: " + scopeErr.Error()), nil
				}
				if len(assets) == 0 {
					return actool.Errorf("asset is not in the current task scope"), nil
				}
			}
			matches, matchErr := t.knowledge.AssetMatches(ctx, a.AssetID)
			if matchErr != nil {
				return actool.Errorf(matchErr.Error()), nil
			}
			result["asset_suggestions"] = matches
		}
		return jsonResult(result)
	})
}

// KnowledgeSearchTool exposes the read-only knowledge search for task-less orchestration tools.
func (t *ToolSet) KnowledgeSearchTool() actool.CoreTool { return t.knowledgeSearch() }
