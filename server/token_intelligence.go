package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intelcache"
	"github.com/Autumn-27/artex/learning"
	"github.com/Autumn-27/artex/rag"
	"github.com/Autumn-27/artex/tokenintel"
	actool "github.com/Autumn-27/norma/tool"
)

type ragEngine struct {
	mu       sync.Mutex
	loaded   bool
	index    *rag.HybridIndex
	provider rag.EmbeddingProvider
	chunks   []rag.Chunk
}

func (s *Server) ensureRAG() *ragEngine {
	if s.ragEngine == nil {
		var provider rag.EmbeddingProvider = rag.NewHashEmbedding(128)
		if url := strings.TrimSpace(os.Getenv("ARTEX_RAG_EMBED_URL")); url != "" {
			provider = rag.NewSidecarEmbedding(url, os.Getenv("ARTEX_RAG_EMBED_MODEL"), 128)
		}
		s.ragEngine = &ragEngine{provider: provider}
	}
	return s.ragEngine
}

func (s *Server) ragIndex() (*ragEngine, error) {
	e := s.ensureRAG()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.loaded {
		return e, nil
	}
	pg := s.m.PG()
	if pg == nil {
		return nil, errors.New("database unavailable")
	}
	docs, err := pg.ListRAGDocuments(1000)
	if err != nil {
		return nil, err
	}
	e.index = rag.NewHybridIndex(e.provider)
	e.chunks = nil
	for _, doc := range docs {
		chunks, err := pg.ListRAGChunks(doc.ID)
		if err != nil {
			return nil, err
		}
		for _, c := range chunks {
			chunk := rag.Chunk{ID: c.Key, DocID: doc.Key, Ordinal: c.Ordinal, Text: c.Text, Tokens: c.Tokens, Hash: c.Hash}
			e.chunks = append(e.chunks, chunk)
			if err := e.index.Add(chunk); err != nil {
				return nil, err
			}
		}
	}
	e.loaded = true
	return e, nil
}

func (s *Server) invalidateRAG() {
	if s.ragEngine == nil {
		return
	}
	s.ragEngine.mu.Lock()
	s.ragEngine.loaded = false
	s.ragEngine.chunks = nil
	s.ragEngine.index = nil
	s.ragEngine.mu.Unlock()
}

func (e *ragEngine) search(query, mode string, limit int) ([]rag.Result, error) {
	if strings.EqualFold(mode, "bm25") {
		idx := rag.NewBM25()
		for _, c := range e.chunks {
			idx.Add(c)
		}
		return idx.Search(query, limit), nil
	}
	if strings.EqualFold(mode, "vector") {
		idx := rag.NewVectorIndex(e.provider)
		for _, c := range e.chunks {
			if err := idx.Add(c); err != nil {
				return nil, err
			}
		}
		return idx.Search(query, limit)
	}
	return e.index.Search(query, limit)
}

func (s *Server) semanticCache() *intelcache.SemanticCache {
	if s.semCache == nil {
		s.semCache = intelcache.NewSemanticCache(0.9)
	}
	if !s.semLoaded {
		if pg := s.m.PG(); pg != nil {
			entries, err := pg.ListSemanticCacheEntries(1000)
			if err == nil {
				for _, entry := range entries {
					s.semCache.Put(entry.Key, entry.Namespace, entry.Query, entry.Answer, entry.Tokens)
				}
			}
		}
		s.semLoaded = true
	}
	return s.semCache
}

func decodeTI(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := decode(w, r, v); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func (s *Server) registerTokenIntelligence(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tokens/diff", s.handleTokenDiff)
	mux.HandleFunc("GET /api/tokens/quality", s.handleTokenQualityGet)
	mux.HandleFunc("POST /api/tokens/quality", s.handleTokenQualityPost)
	mux.HandleFunc("GET /api/rag/stats", s.handleRAGStats)
	mux.HandleFunc("GET /api/rag/documents", s.handleRAGDocuments)
	mux.HandleFunc("POST /api/rag/ingest", s.handleRAGIngest)
	mux.HandleFunc("POST /api/rag/search", s.handleRAGSearch)
	mux.HandleFunc("GET /api/cache/stats", s.handleCacheStats)
	mux.HandleFunc("GET /api/cache/semantic", s.handleSemanticCacheSearch)
	mux.HandleFunc("POST /api/cache/semantic", s.handleSemanticCachePut)
	mux.HandleFunc("POST /api/cache/prompt", s.handlePromptCacheRecord)
	mux.HandleFunc("GET /api/learning/samples", s.handleLearningSamplesGet)
	mux.HandleFunc("POST /api/learning/samples", s.handleLearningSamplesPost)
	mux.HandleFunc("GET /api/learning/insights", s.handleLearningInsightsGet)
	mux.HandleFunc("POST /api/learning/evaluate", s.handleLearningEvaluate)
	mux.HandleFunc("POST /api/learning/promote", s.handleLearningPromote)
	mux.HandleFunc("POST /api/learning/reject", s.handleLearningReject)
}

func (s *Server) handleTokenDiff(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	summary, err := pg.TokenDiffSummary()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	metrics, err := pg.ListTokenMetrics(50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	quality, err := pg.TokenQualitySummary()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"summary": summary, "metrics": metrics, "quality": quality,
	})
}

func (s *Server) handleTokenQualityGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	events, err := pg.ListTokenQualityEvents(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary, err := pg.TokenQualitySummary()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "summary": summary})
}

func (s *Server) handleTokenQualityPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID   string `json:"task_id"`
		MetricID int64  `json:"metric_id"`
		Label    string `json:"label"`
		Reason   string `json:"reason"`
		Source   string `json:"source"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Label) == "" {
		writeErr(w, http.StatusBadRequest, "label is required")
		return
	}
	if strings.TrimSpace(req.Source) == "" {
		req.Source = "manual"
	}
	event := &db.TokenQualityEvent{
		TaskID: req.TaskID, MetricID: req.MetricID, Label: req.Label,
		Score: tokenintel.QualityScore(tokenintel.QualityLabel(req.Label)), Reason: req.Reason, Source: req.Source,
	}
	id, err := pg.InsertTokenQualityEvent(event)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	event.ID = id
	writeJSON(w, http.StatusCreated, event)
}

func (s *Server) handleRAGStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.RAGStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleRAGDocuments(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	docID := atoiDefault(r.URL.Query().Get("document_id"), 0)
	if docID > 0 {
		chunks, err := pg.ListRAGChunks(int64(docID))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"chunks": chunks})
		return
	}
	docs, err := pg.ListRAGDocuments(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"documents": docs})
}

func (s *Server) handleRAGIngest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Key       string   `json:"doc_key"`
		Title     string   `json:"title"`
		Source    string   `json:"source"`
		Tags      []string `json:"tags"`
		Text      string   `json:"text"`
		MaxTokens int      `json:"max_tokens"`
		Overlap   int      `json:"overlap"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Key) == "" {
		writeErr(w, http.StatusBadRequest, "doc_key is required")
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeErr(w, http.StatusBadRequest, "text is required")
		return
	}
	chunks := rag.ChunkText(req.Key, req.Text, req.MaxTokens, req.Overlap)
	if len(chunks) == 0 {
		writeErr(w, http.StatusBadRequest, "text produced no chunks")
		return
	}
	provider := s.ensureRAG().provider
	sum := sha256.Sum256([]byte(req.Text))
	doc := &db.RAGDocument{
		Key: req.Key, Title: req.Title, Source: req.Source, Tags: req.Tags,
		ContentHash: hex.EncodeToString(sum[:]), ChunkCount: len(chunks), Status: "active",
	}
	docID, err := pg.UpsertRAGDocument(doc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range chunks {
		vector, err := provider.Embed(c.Text)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, err = pg.UpsertRAGChunk(&db.RAGChunk{
			DocumentID: docID, Ordinal: c.Ordinal, Key: c.ID, Text: c.Text,
			Embedding: vector, Tokens: c.Tokens, Hash: c.Hash,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	doc.ID = docID
	s.invalidateRAG()
	writeJSON(w, http.StatusCreated, map[string]any{"document": doc, "chunks": len(chunks)})
}

func (s *Server) handleRAGSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Query     string `json:"query"`
		Limit     int    `json:"limit"`
		Mode      string `json:"mode"`
		Namespace string `json:"namespace"`
		TaskID    string `json:"task_id"`
		UseCache  *bool  `json:"use_cache"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeErr(w, http.StatusBadRequest, "query is required")
		return
	}
	if req.Namespace == "" {
		req.Namespace = "rag"
	}
	useCache := req.UseCache == nil || *req.UseCache
	started := time.Now()
	if useCache {
		if hit, ok := s.semanticCache().Get(req.Namespace, req.Query); ok {
			var results []rag.Result
			if json.Unmarshal([]byte(hit.Answer), &results) == nil {
				s.recordRAGStat(pg, req.TaskID, req.Query, req.Mode, len(results), hit.Score, hit.Tokens, true, started)
				_ = pg.RecordSemanticCacheHit(hit.Key, req.Namespace, hit.Score)
				writeJSON(w, http.StatusOK, map[string]any{
					"results": results, "cache_hit": true, "score": hit.Score, "mode": "cache",
				})
				return
			}
		}
	}
	engine, err := s.ragIndex()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = "hybrid"
	}
	var results []rag.Result
	if strings.EqualFold(mode, "vector") {
		vector, embedErr := engine.provider.Embed(req.Query)
		if embedErr == nil {
			hits, vecErr := pg.VectorRAGSearch(vector, req.Limit)
			if vecErr == nil {
				for _, hit := range hits {
					results = append(results, rag.Result{
						Chunk: rag.Chunk{
							ID: hit.Key, DocID: hit.DocKey, Ordinal: hit.Ordinal,
							Text: hit.Text, Tokens: hit.Tokens, Hash: hit.Hash,
						},
						Score: hit.Score,
					})
				}
			}
		}
	}
	if len(results) == 0 {
		results, err = engine.search(req.Query, mode, req.Limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	tokens := 0
	best := 0.0
	for _, result := range results {
		tokens += result.Tokens
		if result.Score > best {
			best = result.Score
		}
	}
	s.recordRAGStat(pg, req.TaskID, req.Query, mode, len(results), best, tokens, false, started)
	if useCache && len(results) > 0 {
		encoded, err := json.Marshal(results)
		if err == nil {
			key := intelcache.SemanticKey(req.Namespace, req.Query)
			entry := &db.SemanticCacheEntry{Key: key, Namespace: req.Namespace, Query: req.Query, Answer: string(encoded), Score: best, Tokens: tokens}
			_, err = pg.UpsertSemanticCacheEntry(entry)
			if err == nil {
				s.semanticCache().Put(key, req.Namespace, req.Query, entry.Answer, tokens)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results, "cache_hit": false, "score": best, "mode": mode,
	})
}

func (s *Server) recordRAGStat(pg *db.DB, taskID, query, mode string, count int, score float64, tokens int, cacheHit bool, started time.Time) {
	sum := sha256.Sum256([]byte(query))
	_, _ = pg.InsertRAGQueryStat(&db.RAGQueryStat{
		TaskID: taskID, QueryHash: hex.EncodeToString(sum[:]), Mode: mode, ResultCount: count,
		Score: score, Tokens: tokens, CacheHit: cacheHit, LatencyMs: int(time.Since(started).Milliseconds()),
	})
}

func (s *Server) handleCacheStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	prompt, err := pg.PromptCacheStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	semantic, err := pg.SemanticCacheStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	promptEntries, err := pg.ListPromptCacheEntries(20)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	semanticEntries, err := pg.ListSemanticCacheEntries(20)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"prompt": prompt, "semantic": semantic,
		"prompt_entries": promptEntries, "semantic_entries": semanticEntries,
	})
}

func (s *Server) handleSemanticCachePut(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Namespace string `json:"namespace"`
		Query     string `json:"query"`
		Answer    string `json:"answer"`
		Tokens    int    `json:"tokens"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.Namespace == "" {
		req.Namespace = "default"
	}
	if strings.TrimSpace(req.Query) == "" {
		writeErr(w, http.StatusBadRequest, "query is required")
		return
	}
	key := intelcache.SemanticKey(req.Namespace, req.Query)
	entry := &db.SemanticCacheEntry{Key: key, Namespace: req.Namespace, Query: req.Query, Answer: req.Answer, Tokens: req.Tokens}
	id, err := pg.UpsertSemanticCacheEntry(entry)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.semanticCache().Put(key, req.Namespace, req.Query, req.Answer, req.Tokens)
	entry.ID = id
	writeJSON(w, http.StatusCreated, entry)
}

func (s *Server) handleSemanticCacheSearch(w http.ResponseWriter, r *http.Request) {
	namespace := r.URL.Query().Get("namespace")
	if namespace == "" {
		namespace = "default"
	}
	query := r.URL.Query().Get("query")
	if strings.TrimSpace(query) == "" {
		writeErr(w, http.StatusBadRequest, "query is required")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hit, ok := s.semanticCache().Get(namespace, query)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"hit": false})
		return
	}
	_ = pg.RecordSemanticCacheHit(hit.Key, namespace, hit.Score)
	writeJSON(w, http.StatusOK, map[string]any{"hit": true, "match": hit})
}

func (s *Server) handlePromptCacheRecord(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		db.PromptCacheEntry
		Hit bool `json:"hit"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	entry := req.PromptCacheEntry
	if entry.Key == "" {
		entry.Key = intelcache.PromptKey(entry.Model, entry.ProfileName, entry.TaskID, entry.PromptVersion)
	}
	if err := pg.RecordPromptCache(&entry, req.Hit); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": entry.Key, "hit": req.Hit})
}

func (s *Server) handleLearningSamplesGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	samples, err := pg.ListLearningSamples(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"samples": samples})
}

func (s *Server) handleLearningSamplesPost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.LearningSample
	if !decodeTI(w, r, &req) {
		return
	}
	id, err := pg.InsertLearningSample(&req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.ID = id
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleLearningEvaluate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.ListLearningSamples(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	samples := make([]learning.Sample, 0, len(rows))
	for _, row := range rows {
		samples = append(samples, learning.Sample{
			TaskID: row.TaskID, PromptVersion: row.PromptVersion, QualityLabel: row.QualityLabel,
			LocalTokens: row.LocalTokens, ActualTokens: row.ActualTokens, DeltaPct: int(row.DeltaPct),
			RagEnabled: row.RagEnabled, CacheHit: row.CacheHit,
		})
	}
	insights := learning.Evaluate(samples)
	for _, insight := range insights {
		_, err := pg.UpsertLearningInsight(&db.LearningInsight{
			Name: insight.Name, Condition: insight.Condition, Action: insight.Action,
			Status: insight.Status, Confidence: insight.Confidence, Evaluations: len(samples),
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"insights": insights, "samples": len(samples)})
}

func (s *Server) handleLearningInsightsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	insights, err := pg.ListLearningInsights(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"insights": insights})
}

func (s *Server) handleLearningPromote(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs           []int64 `json:"ids"`
		MinConfidence float64 `json:"min_confidence"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids are required")
		return
	}
	all, err := pg.ListLearningInsights(500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	byID := make(map[int64]db.LearningInsight, len(all))
	for _, insight := range all {
		byID[insight.ID] = insight
	}
	selected := make([]learning.Insight, 0, len(req.IDs))
	for _, id := range req.IDs {
		row, ok := byID[id]
		if !ok {
			writeErr(w, http.StatusBadRequest, "unknown insight id: "+strconv.FormatInt(id, 10))
			return
		}
		selected = append(selected, learning.Insight{Name: row.Name, Condition: row.Condition, Action: row.Action, Status: row.Status, Confidence: row.Confidence})
	}
	if !learning.CanPromote(selected, req.MinConfidence) {
		writeErr(w, http.StatusBadRequest, "insights do not pass promotion gate")
		return
	}
	for _, id := range req.IDs {
		if err := pg.SetLearningInsightStatus(id, "promoted"); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"promoted": req.IDs})
}

func (s *Server) handleLearningReject(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if !decodeTI(w, r, &req) {
		return
	}
	if req.ID <= 0 {
		writeErr(w, http.StatusBadRequest, "id is required")
		return
	}
	if err := pg.SetLearningInsightStatus(req.ID, "rejected"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rejected": req.ID})
}

func (s *Server) tokenIntelligenceTools() []actool.CoreTool {
	schema := map[string]any{"type": "object", "properties": map[string]any{}}
	return []actool.CoreTool{
		roTool("token_diff_summary", "Local vs online token diff summary and saving percentage.", schema, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			summary, err := pg.TokenDiffSummary()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(summary)
		}),
		roTool("rag_search", "Search the local RAG index with lexical, vector, or hybrid ranking.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string"},
				"limit": map[string]any{"type": "integer"},
				"mode":  map[string]any{"type": "string", "enum": []string{"hybrid", "bm25", "vector"}},
			},
			"required": []string{"query"},
		}, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
				Mode  string `json:"mode"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			engine, err := s.ragIndex()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			results, err := engine.search(args.Query, args.Mode, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(results)
		}),
		roTool("learning_insights", "List shadow and promoted local learning insights.", schema, func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			pg := s.m.PG()
			if pg == nil {
				return jsonResult(map[string]any{"error": "database unavailable"})
			}
			insights, err := pg.ListLearningInsights(50)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(insights)
		}),
	}
}
