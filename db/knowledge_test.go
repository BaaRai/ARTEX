package db

import (
	"context"
	"encoding/json"
	"testing"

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
	got := reciprocalRankFuse([][]KnowledgeSearchResult{{
		{DocumentID: "long", Match: "full_text"}, {DocumentID: "long", Match: "full_text"}, {DocumentID: "other", Match: "full_text"},
	}}, 3)
	if len(got) != 2 {
		t.Fatalf("fused results = %#v, want two unique documents", got)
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
	if err = json.Unmarshal(raw, &suggestions); err != nil || len(suggestions) != 1 || suggestions[0].CVE != "CVE-2025-0007" {
		t.Fatalf("asset suggestions = %s, %v; want attached source-backed CVE", raw, err)
	}
}
