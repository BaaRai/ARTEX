package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestKnowledgeGenerationPromotionKeepsLastCompleteSnapshot(t *testing.T) {
	_, d := openScratch(t, "knowledge_generation")
	ctx := context.Background()
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "osv", Kind: "archive", URL: "https://example.test/osv.zip", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	put := func(generation, key, title string) {
		t.Helper()
		err := store.PutDocument(ctx, generation, KnowledgeDocument{
			SourceName: "osv", ExternalID: key, Title: title, URL: "https://example.test/" + key,
			ContentType: "application/json", Content: `{"id":"` + key + `"}`,
		}, []KnowledgeChunk{{Ordinal: 0, Text: title}}, []KnowledgeEntity{{Kind: "osv", Key: key, Label: title, Data: json.RawMessage(`{}`)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	first, err := store.BeginSync(ctx, "osv")
	if err != nil {
		t.Fatal(err)
	}
	put(first, "OSV-1", "old snapshot")
	if err := store.PutEnrichments(ctx, first, "osv", []KnowledgeEnrichment{{Kind: "cve", Key: "CVE-2025-12345", ValueKind: "epss", Data: json.RawMessage(`{"epss":0.42,"percentile":0.91}`)}}); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteSync(ctx, "osv", first, "cursor-1"); err != nil {
		t.Fatal(err)
	}
	results, err := store.Search(ctx, KnowledgeSearchQuery{Text: "CVE-2025-12345", Source: "osv"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Match != "exact_id" || results[0].Source != "osv" {
		t.Fatalf("exact enrichment results = %#v", results)
	}
	identifierResults, err := store.Search(ctx, KnowledgeSearchQuery{Text: "OSV-1", Source: "osv"})
	if err != nil || len(identifierResults) == 0 || identifierResults[0].Match != "exact_id" {
		t.Fatalf("exact entity rank = %#v, %v; exact ID should outrank prose match", identifierResults, err)
	}
	textResults, err := store.Search(ctx, KnowledgeSearchQuery{Text: "old snapshot", Source: "osv"})
	if err != nil {
		t.Fatal(err)
	}
	if len(textResults) == 0 || textResults[0].Match != "full_text" {
		t.Fatalf("full-text results = %#v", textResults)
	}
	graph, err := store.Graph(ctx, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) == 0 {
		t.Fatalf("graph = %#v, want current nodes", graph)
	}
	centered, err := store.Graph(ctx, "OSV-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(centered.Nodes) == 0 || centered.Nodes[0].Key != "OSV-1" {
		t.Fatalf("centered graph = %#v", centered)
	}

	partial, err := store.BeginSync(ctx, "osv")
	if err != nil {
		t.Fatal(err)
	}
	put(partial, "OSV-2", "partial snapshot")
	if err := store.FailSync(ctx, "osv", partial, "upstream stopped", true); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CurrentDocument(ctx, "osv", "OSV-1"); err != nil || got == nil {
		t.Fatalf("last complete document = %#v, %v; want OSV-1", got, err)
	}
	if got, err := store.CurrentDocument(ctx, "osv", "OSV-2"); err != nil || got != nil {
		t.Fatalf("partial document = %#v, %v; want absent", got, err)
	}

	third, err := store.BeginSync(ctx, "osv")
	if err != nil {
		t.Fatal(err)
	}
	put(third, "OSV-3", "new snapshot")
	if err := store.CompleteSync(ctx, "osv", third, "cursor-3"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CurrentDocument(ctx, "osv", "OSV-1"); err != nil || got != nil {
		t.Fatalf("superseded document = %#v, %v; want absent", got, err)
	}
	if got, err := store.CurrentDocument(ctx, "osv", "OSV-3"); err != nil || got == nil {
		t.Fatalf("new document = %#v, %v; want OSV-3", got, err)
	}
}

func TestKnowledgeBoundsLongIdentifiersAndFiltersGraphKind(t *testing.T) {
	_, d := openScratch(t, "knowledge_bounds")
	ctx := context.Background()
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "cvelist", Kind: "archive", URL: "https://example.test/cvelist.tar.gz", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	generation, err := store.BeginSync(ctx, "cvelist")
	if err != nil {
		t.Fatal(err)
	}
	longKey := "vendor:" + strings.Repeat("product-name-", 40)
	doc := KnowledgeDocument{SourceName: "cvelist", ExternalID: "CVE-2025-99999", Title: "bounded identifiers", Content: "record"}
	entities := []KnowledgeEntity{
		{Kind: "product", Key: longKey, Label: "long product"},
		{Kind: "cve", Key: "CVE-2025-99999", Label: "Test CVE"},
		{Kind: "cwe", Key: "CWE-79", Label: "Cross-site Scripting"},
		{Kind: "cwe", Key: "CWE-74", Label: "Injection"},
	}
	links := []KnowledgeLink{
		{FromKind: "cve", FromKey: "CVE-2025-99999", Relation: "affects", ToKind: "product", ToKey: longKey},
		{FromKind: "cwe", FromKey: "CWE-79", Relation: "child_of", ToKind: "cwe", ToKey: "CWE-74"},
	}
	if err := store.PutDocument(ctx, generation, doc, []KnowledgeChunk{{Ordinal: 0, Text: "record"}}, entities, links); err != nil {
		t.Fatalf("PutDocument with oversized upstream product key: %v", err)
	}
	if got := boundedKnowledgeKey(longKey, 256); utf8.RuneCountInString(got) > 256 || got != boundedKnowledgeKey(longKey, 256) {
		t.Fatalf("bounded key is not stable and within limit: %d runes", utf8.RuneCountInString(got))
	}
	if err := store.CompleteSync(ctx, "cvelist", generation, ""); err != nil {
		t.Fatal(err)
	}
	graph, err := store.Graph(ctx, "", 20, "cwe")
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 2 || graph.Nodes[0].Kind != "cwe" || len(graph.Edges) != 0 {
		t.Fatalf("CWE-filtered graph = %#v", graph)
	}
	centered, err := store.Graph(ctx, "CWE-79", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(centered.Nodes) != 2 || len(centered.Edges) != 1 || centered.Edges[0].Source != "cve:CVE-2025-99999" || centered.Edges[0].Target != "cwe:CWE-79" {
		t.Fatalf("centered CWE graph should show only its CVE relationships, not other CWEs: %#v", centered)
	}
}

func TestBoundedKnowledgeDocumentIDsRemainCollisionResistant(t *testing.T) {
	prefix := strings.Repeat("x", 512)
	first := boundedKnowledgeKey(prefix+"-first", 512)
	second := boundedKnowledgeKey(prefix+"-second", 512)
	if first == second {
		t.Fatalf("distinct upstream document IDs collapsed to %q", first)
	}
	if boundedKnowledgeKey("ordinary-record.json", 512) != "ordinary-record.json" {
		t.Fatal("ordinary document ID changed during normalization")
	}
}

func TestKnowledgeGraphFindsCoMentionedCVEFromAnyActiveSource(t *testing.T) {
	_, d := openScratch(t, "knowledge_graph_mentions")
	ctx := context.Background()
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "advisories", Kind: "markdown", URL: "https://example.test/advisories", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	generation, err := store.BeginSync(ctx, "advisories")
	if err != nil {
		t.Fatal(err)
	}
	doc := KnowledgeDocument{SourceName: "advisories", ExternalID: "advisory-1", Title: "CVE and weakness", Content: "CVE-2025-12345 relates to CWE-79."}
	entities := []KnowledgeEntity{
		{Kind: "cve", Key: "CVE-2025-12345", Label: "CVE-2025-12345"},
		{Kind: "cwe", Key: "CWE-79", Label: "Cross-site scripting"},
	}
	if err := store.PutDocument(ctx, generation, doc, []KnowledgeChunk{{Ordinal: 0, Text: doc.Content}}, entities, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteSync(ctx, "advisories", generation, ""); err != nil {
		t.Fatal(err)
	}
	graph, err := store.Graph(ctx, "CWE-79", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 2 || len(graph.Edges) != 1 || graph.Edges[0].Relation != "mentions" {
		t.Fatalf("centered co-mention graph = %#v, want CWE, CVE and their mention edge", graph)
	}
}

func TestKnowledgeStartupRecoversOnlyStaleSyncRuns(t *testing.T) {
	_, d := openScratch(t, "knowledge_recover_sync")
	ctx := context.Background()
	store := d.Knowledge()
	for _, name := range []string{"stale", "fresh"} {
		if err := store.EnsureSource(ctx, KnowledgeSource{Name: name, Kind: "archive", URL: "https://example.test/" + name, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	staleGeneration, err := store.BeginSync(ctx, "stale")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE knowledge_sync_runs SET started_at=now()-interval '3 minutes' WHERE source_name='stale' AND generation=$1::uuid`, staleGeneration); err != nil {
		t.Fatal(err)
	}
	lease, acquired, err := store.TrySyncLock(ctx, "fresh")
	if err != nil || !acquired {
		t.Fatalf("acquire active source lease = %v, %v", acquired, err)
	}
	defer lease.Release()
	if _, err := store.BeginSync(ctx, "fresh"); err != nil {
		t.Fatal(err)
	}
	recovered, err := store.RecoverInterruptedSyncs(ctx, 2*time.Minute)
	if err != nil || recovered != 1 {
		t.Fatalf("recovered = %d, err = %v; want one stale run", recovered, err)
	}
	sources, err := store.ListSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, source := range sources {
		states[source.Name] = source.LastSyncState
	}
	if states["stale"] != "failed" || states["fresh"] != "running" {
		t.Fatalf("sync states after recovery = %#v", states)
	}
}

func TestKnowledgeHybridRankingFusesBroadChannelCandidates(t *testing.T) {
	got := reciprocalRankFuse([][]KnowledgeSearchResult{
		{{DocumentID: "lex-1", Match: "full_text"}, {DocumentID: "shared", Match: "full_text"}},
		{{DocumentID: "shared", Match: "vector"}, {DocumentID: "vec-2", Match: "vector"}},
		{{DocumentID: "curve-3", Match: "hilbert"}},
	}, 3)
	if len(got) != 3 || got[0].DocumentID != "shared" || got[0].Match != "hybrid" {
		t.Fatalf("fused order = %#v, want cross-channel shared result first", got)
	}
	if !optionalVectorUnavailable(&pgconn.PgError{Code: "42704", Message: "type halfvec does not exist"}) {
		t.Fatal("missing optional pgvector type should fall back to lexical results")
	}
	if optionalVectorUnavailable(&pgconn.PgError{Code: "08006", Message: "database connection lost"}) {
		t.Fatal("database connection failure must not be hidden as optional vector absence")
	}
}

func TestKnowledgeFusionCountsEachDocumentOncePerChannel(t *testing.T) {
	got := reciprocalRankFuse([][]KnowledgeSearchResult{
		{{DocumentID: "A", Match: "full_text"}, {DocumentID: "A", Match: "full_text"}, {DocumentID: "B", Match: "full_text"}},
		{{DocumentID: "B", Match: "vector"}},
	}, 2)
	if len(got) != 2 || got[0].DocumentID != "B" {
		t.Fatalf("fused results = %#v, want two unique documents with B first", got)
	}
}

func TestKnowledgeSearchResultJSONUsesBrowserFieldNames(t *testing.T) {
	encoded, err := json.Marshal(KnowledgeSearchResult{DocumentID: "doc-1", Match: "full_text"})
	if err != nil || !strings.Contains(string(encoded), `"document_id"`) || strings.Contains(string(encoded), `"DocumentID"`) {
		t.Fatalf("search result JSON = %s, %v; want browser field names", encoded, err)
	}
}

func TestKnowledgeVectorSearchWhenExtensionIsAvailable(t *testing.T) {
	_, d := openScratch(t, "knowledge_vector")
	ctx := context.Background()
	var available bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='vector')`).Scan(&available); err != nil {
		t.Fatal(err)
	}
	if !available {
		t.Skip("pgvector is not installed")
	}
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "osv", Kind: "osv-json", URL: "https://example.test/osv", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	generation, err := store.BeginSync(ctx, "osv")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.PutDocument(ctx, generation, KnowledgeDocument{SourceName: "osv", ExternalID: "OSV-EMBED-1", Title: "Vector fixture", Content: "a distinctive stored vulnerability record"}, []KnowledgeChunk{{Ordinal: 0, Text: "a distinctive stored vulnerability record"}}, []KnowledgeEntity{{Kind: "osv", Key: "OSV-EMBED-1", Label: "Vector fixture"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteSync(ctx, "osv", generation, ""); err != nil {
		t.Fatal(err)
	}
	if err = store.EnsureSource(ctx, KnowledgeSource{Name: "cvelist", Kind: "cve-json5", URL: "https://example.test/cves", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	otherGeneration, err := store.BeginSync(ctx, "cvelist")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.PutDocument(ctx, otherGeneration, KnowledgeDocument{SourceName: "cvelist", ExternalID: "CVE-2025-9000", Title: "Other source fixture", Content: "must not be backfilled by an OSV-only run"}, []KnowledgeChunk{{Ordinal: 0, Text: "must not be backfilled by an OSV-only run"}}, []KnowledgeEntity{{Kind: "cve", Key: "CVE-2025-9000", Label: "Other source fixture"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteSync(ctx, "cvelist", otherGeneration, ""); err != nil {
		t.Fatal(err)
	}
	pending, err := store.PendingEmbeddingChunks(ctx, "fixture-384", "osv", 10)
	if err != nil || len(pending) != 1 || pending[0].Text != "a distinctive stored vulnerability record" {
		t.Fatalf("OSV-scoped embedding candidates = %#v, %v; want only the OSV chunk", pending, err)
	}
	vector := make([]float32, 384)
	vector[0] = 1
	if err = store.PutEmbeddings(ctx, generation, "osv", "OSV-EMBED-1", "fixture-384", []int{0}, [][]float32{vector}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Search(ctx, KnowledgeSearchQuery{Text: "unrelated query", Source: "osv", Limit: 5, Embedding: vector, Model: "fixture-384"})
	if err != nil || len(got) != 1 || got[0].DocumentID == "" {
		t.Fatalf("vector search = %#v, %v; want the embedded fixture", got, err)
	}
}

func TestPassiveKnowledgeMatchesAreAttachedToAsset(t *testing.T) {
	_, d := openScratch(t, "knowledge_asset_matches")
	ctx := context.Background()
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "cvelist", Kind: "cve-json5", URL: "https://example.test/cves", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	generation, err := store.BeginSync(ctx, "cvelist")
	if err != nil {
		t.Fatal(err)
	}
	err = store.PutDocument(ctx, generation, KnowledgeDocument{SourceName: "cvelist", ExternalID: "CVE-2025-0007", Title: "Nginx issue", URL: "https://www.cve.org/CVERecord?id=CVE-2025-0007", Content: "Nginx issue affects nginx version 1.2.3"}, []KnowledgeChunk{{Ordinal: 0, Text: "Nginx issue affects nginx version 1.2.3"}}, []KnowledgeEntity{
		{Kind: "cve", Key: "CVE-2025-0007", Label: "Nginx issue"},
		{Kind: "product_version", Key: "nginx@1.2.3", Label: "nginx 1.2.3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = store.PutDocument(ctx, generation, KnowledgeDocument{SourceName: "cvelist", ExternalID: "CVE-2025-0008", Title: "Another Nginx issue", URL: "https://www.cve.org/CVERecord?id=CVE-2025-0008", Content: "Another issue affects nginx version 1.2.3"}, []KnowledgeChunk{{Ordinal: 0, Text: "Another issue affects nginx version 1.2.3"}}, []KnowledgeEntity{
		{Kind: "cve", Key: "CVE-2025-0008", Label: "Another Nginx issue"},
		{Kind: "product_version", Key: "nginx@1.2.3", Label: "nginx 1.2.3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteSync(ctx, "cvelist", generation, ""); err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,service_name) VALUES('service','other','nginx/1.2.3') RETURNING id`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if _, err = store.SuggestAssetMatches(ctx, assetID, "nginx/1.2.3"); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = d.QueryRow(`SELECT extra->'knowledge_suggestions' FROM assets WHERE id=$1`, assetID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var suggestions []KnowledgeAssetMatch
	if err = json.Unmarshal(raw, &suggestions); err != nil || len(suggestions) != 2 {
		t.Fatalf("asset suggestions = %s, %v; want both CVEs sharing nginx@1.2.3", raw, err)
	}
	seen := map[string]bool{}
	for _, suggestion := range suggestions {
		seen[suggestion.CVE] = true
	}
	if !seen["CVE-2025-0007"] || !seen["CVE-2025-0008"] {
		t.Fatalf("asset suggestions = %s; shared product/version lost a CVE", raw)
	}
	if _, err = store.SuggestAssetMatches(ctx, assetID, strings.Repeat("nginx/1.2.3 ", 40)); err != nil {
		t.Fatalf("repeated product/version suggestions: %v", err)
	}
	var maxMatchedValue int
	if err = d.QueryRow(`SELECT max(length(matched_value)) FROM knowledge_asset_matches WHERE asset_id=$1`, assetID).Scan(&maxMatchedValue); err != nil {
		t.Fatal(err)
	}
	if maxMatchedValue > 512 {
		t.Fatalf("matched_value length = %d, want at most 512", maxMatchedValue)
	}
}

func TestKnowledgeReplacementDeletesUnreferencedSharedEntity(t *testing.T) {
	_, d := openScratch(t, "knowledge_entity_cleanup")
	ctx := context.Background()
	store := d.Knowledge()
	if err := store.EnsureSource(ctx, KnowledgeSource{Name: "cleanup-test", Kind: "text", URL: "https://example.test/cleanup", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	generation, err := store.BeginSync(ctx, "cleanup-test")
	if err != nil {
		t.Fatal(err)
	}
	put := func(id string, entities []KnowledgeEntity) {
		t.Helper()
		if err := store.PutDocument(ctx, generation, KnowledgeDocument{SourceName: "cleanup-test", ExternalID: id, Title: id, Content: "document content"}, []KnowledgeChunk{{Ordinal: 0, Text: "document content"}}, entities, nil); err != nil {
			t.Fatal(err)
		}
	}
	shared := []KnowledgeEntity{{Kind: "cve", Key: "CVE-2025-4242", Label: "Shared issue"}}
	put("A", shared)
	put("B", shared)
	put("A", nil)
	put("B", nil)
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM knowledge_entities WHERE source_name='cleanup-test' AND generation=$1::uuid AND kind='cve' AND entity_key='CVE-2025-4242'`, generation).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("unreferenced shared entities = %d, want 0", count)
	}
}
