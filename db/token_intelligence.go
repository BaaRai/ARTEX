package db

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type TokenMetric struct {
	ID              int64     `json:"id"`
	TaskID          string    `json:"task_id"`
	ExplorationID   int64     `json:"exploration_id"`
	Worker          string    `json:"worker"`
	Model           string    `json:"model"`
	ProfileName     string    `json:"profile_name"`
	LocalIn         int       `json:"local_in"`
	LocalOut        int       `json:"local_out"`
	ActualIn        int       `json:"actual_in"`
	ActualOut       int       `json:"actual_out"`
	DeltaIn         int       `json:"delta_in"`
	DeltaOut        int       `json:"delta_out"`
	DeltaPct        float64   `json:"delta_pct"`
	SavingPct       float64   `json:"saving_pct"`
	CacheRead       int       `json:"cache_read"`
	CacheWrite      int       `json:"cache_write"`
	RagTokens       int       `json:"rag_tokens"`
	CompactionSaved int       `json:"compaction_saved"`
	PromptVersion   string    `json:"prompt_version"`
	RagEnabled      bool      `json:"rag_enabled"`
	CacheHit        bool      `json:"cache_hit"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
}

type TokenDiffSummary struct {
	Calls            int64   `json:"calls"`
	LocalTokens      int64   `json:"local_tokens"`
	ActualTokens     int64   `json:"actual_tokens"`
	SavedTokens      int64   `json:"saved_tokens"`
	AvgDeltaPct      float64 `json:"avg_delta_pct"`
	AvgSavingPct     float64 `json:"avg_saving_pct"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	RagTokens        int64   `json:"rag_tokens"`
}

type TokenQualityEvent struct {
	ID        int64     `json:"id"`
	TaskID    string    `json:"task_id"`
	MetricID  int64     `json:"metric_id"`
	Label     string    `json:"label"`
	Score     float64   `json:"score"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

type TokenQualitySummary struct {
	Events   int64            `json:"events"`
	AvgScore float64          `json:"avg_score"`
	ByLabel  map[string]int64 `json:"by_label"`
}

type RAGDocument struct {
	ID          int64     `json:"id"`
	Key         string    `json:"doc_key"`
	Title       string    `json:"title"`
	Source      string    `json:"source"`
	Tags        []string  `json:"tags"`
	ContentHash string    `json:"content_hash"`
	ChunkCount  int       `json:"chunk_count"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RAGChunk struct {
	ID         int64     `json:"id"`
	DocumentID int64     `json:"document_id"`
	Ordinal    int       `json:"ordinal"`
	Key        string    `json:"chunk_key"`
	Text       string    `json:"text"`
	Embedding  []float64 `json:"embedding"`
	Tokens     int       `json:"tokens"`
	Hash       string    `json:"hash"`
	CreatedAt  time.Time `json:"created_at"`
}

type RAGVectorHit struct {
	RAGChunk
	DocKey string  `json:"doc_key"`
	Score  float64 `json:"score"`
}

type RAGQueryStat struct {
	ID          int64     `json:"id"`
	TaskID      string    `json:"task_id"`
	QueryHash   string    `json:"query_hash"`
	Mode        string    `json:"mode"`
	ResultCount int       `json:"result_count"`
	Score       float64   `json:"score"`
	Tokens      int       `json:"tokens"`
	CacheHit    bool      `json:"cache_hit"`
	LatencyMs   int       `json:"latency_ms"`
	CreatedAt   time.Time `json:"created_at"`
}

type RAGStats struct {
	Documents      int64 `json:"documents"`
	Chunks         int64 `json:"chunks"`
	Queries        int64 `json:"queries"`
	CacheHits      int64 `json:"cache_hits"`
	EmbeddedChunks int64 `json:"embedded_chunks"`
}

type PromptCacheEntry struct {
	ID            int64     `json:"id"`
	Key           string    `json:"cache_key"`
	Model         string    `json:"model"`
	ProfileName   string    `json:"profile_name"`
	TaskID        string    `json:"task_id"`
	PromptVersion string    `json:"prompt_version"`
	InputTokens   int       `json:"input_tokens"`
	CacheRead     int       `json:"cache_read"`
	CacheWrite    int       `json:"cache_write"`
	HitCount      int       `json:"hit_count"`
	MissCount     int       `json:"miss_count"`
	SavedTokens   int       `json:"saved_tokens"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type PromptCacheStats struct {
	Entries     int64 `json:"entries"`
	Hits        int64 `json:"hits"`
	Misses      int64 `json:"misses"`
	SavedTokens int64 `json:"saved_tokens"`
}

type SemanticCacheEntry struct {
	ID        int64     `json:"id"`
	Key       string    `json:"cache_key"`
	Namespace string    `json:"namespace"`
	Query     string    `json:"query"`
	Answer    string    `json:"answer"`
	Score     float64   `json:"score"`
	Tokens    int       `json:"tokens"`
	HitCount  int       `json:"hit_count"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SemanticCacheStats struct {
	Entries     int64 `json:"entries"`
	Hits        int64 `json:"hits"`
	SavedTokens int64 `json:"saved_tokens"`
}

type LearningSample struct {
	ID            int64     `json:"id"`
	TaskID        string    `json:"task_id"`
	MetricID      int64     `json:"metric_id"`
	PromptVersion string    `json:"prompt_version"`
	QualityLabel  string    `json:"quality_label"`
	LocalTokens   int       `json:"local_tokens"`
	ActualTokens  int       `json:"actual_tokens"`
	DeltaPct      float64   `json:"delta_pct"`
	RagEnabled    bool      `json:"rag_enabled"`
	CacheHit      bool      `json:"cache_hit"`
	Accepted      bool      `json:"accepted"`
	CreatedAt     time.Time `json:"created_at"`
}

type LearningInsight struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Condition   string     `json:"condition"`
	Action      string     `json:"action"`
	Status      string     `json:"status"`
	Confidence  float64    `json:"confidence"`
	Evaluations int        `json:"evaluations"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	PromotedAt  *time.Time `json:"promoted_at,omitempty"`
}

func (d *DB) InsertTokenMetric(m *TokenMetric) (int64, error) {
	var expID any
	if m.ExplorationID > 0 {
		expID = m.ExplorationID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO token_metrics(task_id, exploration_id, worker, model, profile_name, local_in, local_out,
 actual_in, actual_out, delta_in, delta_out, delta_pct, saving_pct, cache_read, cache_write,
 rag_tokens, compaction_saved, prompt_version, rag_enabled, cache_hit, status)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,NULLIF($18,''),$19,$20,NULLIF($21,''))
RETURNING id`, m.TaskID, expID, m.Worker, m.Model, m.ProfileName, m.LocalIn, m.LocalOut,
		m.ActualIn, m.ActualOut, m.DeltaIn, m.DeltaOut, m.DeltaPct, m.SavingPct, m.CacheRead, m.CacheWrite,
		m.RagTokens, m.CompactionSaved, m.PromptVersion, m.RagEnabled, m.CacheHit, m.Status).Scan(&id)
	return id, err
}

func (d *DB) ListTokenMetrics(limit int) ([]TokenMetric, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, task_id, exploration_id, COALESCE(worker,''), COALESCE(model,''), COALESCE(profile_name,''),
 local_in, local_out, actual_in, actual_out, delta_in, delta_out, delta_pct, saving_pct,
 cache_read, cache_write, rag_tokens, compaction_saved, COALESCE(prompt_version,''),
 rag_enabled, cache_hit, COALESCE(status,''), created_at
FROM token_metrics ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]TokenMetric, 0)
	for rows.Next() {
		var m TokenMetric
		if err := rows.Scan(&m.ID, &m.TaskID, &m.ExplorationID, &m.Worker, &m.Model, &m.ProfileName,
			&m.LocalIn, &m.LocalOut, &m.ActualIn, &m.ActualOut, &m.DeltaIn, &m.DeltaOut, &m.DeltaPct, &m.SavingPct,
			&m.CacheRead, &m.CacheWrite, &m.RagTokens, &m.CompactionSaved, &m.PromptVersion,
			&m.RagEnabled, &m.CacheHit, &m.Status, &m.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, m)
	}
	return items, rows.Err()
}

func (d *DB) TokenDiffSummary() (TokenDiffSummary, error) {
	var s TokenDiffSummary
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(local_in + local_out),0), COALESCE(SUM(actual_in + actual_out),0),
 COALESCE(SUM(GREATEST(actual_in + actual_out - local_in - local_out, 0)),0),
 COALESCE(AVG(delta_pct),0), COALESCE(AVG(saving_pct),0),
 COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), COALESCE(SUM(rag_tokens),0)
FROM token_metrics`).Scan(&s.Calls, &s.LocalTokens, &s.ActualTokens, &s.SavedTokens, &s.AvgDeltaPct,
		&s.AvgSavingPct, &s.CacheReadTokens, &s.CacheWriteTokens, &s.RagTokens)
	return s, err
}

func (d *DB) InsertTokenQualityEvent(e *TokenQualityEvent) (int64, error) {
	var metricID any
	if e.MetricID > 0 {
		metricID = e.MetricID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO token_quality_events(task_id, metric_id, label, score, reason, source)
VALUES (NULLIF($1,''),$2,$3,$4,NULLIF($5,''),NULLIF($6,'')) RETURNING id`,
		e.TaskID, metricID, e.Label, e.Score, e.Reason, e.Source).Scan(&id)
	return id, err
}

func (d *DB) ListTokenQualityEvents(limit int) ([]TokenQualityEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, task_id, metric_id, label, score, COALESCE(reason,''), COALESCE(source,''), created_at
FROM token_quality_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]TokenQualityEvent, 0)
	for rows.Next() {
		var e TokenQualityEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.MetricID, &e.Label, &e.Score, &e.Reason, &e.Source, &e.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

func (d *DB) TokenQualitySummary() (TokenQualitySummary, error) {
	s := TokenQualitySummary{ByLabel: map[string]int64{}}
	if err := d.QueryRow(`SELECT COUNT(*), COALESCE(AVG(score),0) FROM token_quality_events`).Scan(&s.Events, &s.AvgScore); err != nil {
		return s, err
	}
	rows, err := d.Query(`SELECT label, COUNT(*) FROM token_quality_events GROUP BY label ORDER BY label`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var label string
		var count int64
		if err := rows.Scan(&label, &count); err != nil {
			return s, err
		}
		s.ByLabel[label] = count
	}
	return s, rows.Err()
}

func (d *DB) UpsertRAGDocument(doc *RAGDocument) (int64, error) {
	tags, err := json.Marshal(doc.Tags)
	if err != nil {
		return 0, err
	}
	if doc.Tags == nil {
		tags = []byte("[]")
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO rag_documents(doc_key, title, source, tags, content_hash, chunk_count, status)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),$4,NULLIF($5,''),$6,NULLIF($7,''))
ON CONFLICT(doc_key) DO UPDATE SET
 title=EXCLUDED.title, source=EXCLUDED.source, tags=EXCLUDED.tags, content_hash=EXCLUDED.content_hash,
 chunk_count=EXCLUDED.chunk_count, status=EXCLUDED.status, updated_at=now()
RETURNING id`, doc.Key, doc.Title, doc.Source, string(tags), doc.ContentHash, doc.ChunkCount, doc.Status).Scan(&id)
	return id, err
}

func (d *DB) UpsertRAGChunk(c *RAGChunk) (int64, error) {
	embedding, err := json.Marshal(c.Embedding)
	if err != nil {
		return 0, err
	}
	if c.Embedding == nil {
		embedding = []byte("[]")
	}
	var id int64
	if d.hasVectorExtension() {
		err = d.QueryRow(`
INSERT INTO rag_chunks(document_id, ordinal, chunk_key, text, embedding, embedding_vector, tokens, hash)
VALUES ($1,$2,$3,NULLIF($4,''),$5,$6::vector,$7,NULLIF($8,''))
ON CONFLICT(chunk_key) DO UPDATE SET
 ordinal=EXCLUDED.ordinal, text=EXCLUDED.text, embedding=EXCLUDED.embedding,
 embedding_vector=EXCLUDED.embedding_vector, tokens=EXCLUDED.tokens, hash=EXCLUDED.hash
RETURNING id`, c.DocumentID, c.Ordinal, c.Key, c.Text, string(embedding), vectorLiteral(c.Embedding), c.Tokens, c.Hash).Scan(&id)
		return id, err
	}
	err = d.QueryRow(`
INSERT INTO rag_chunks(document_id, ordinal, chunk_key, text, embedding, tokens, hash)
VALUES ($1,$2,$3,NULLIF($4,''),$5,$6,NULLIF($7,''))
ON CONFLICT(chunk_key) DO UPDATE SET
 ordinal=EXCLUDED.ordinal, text=EXCLUDED.text, embedding=EXCLUDED.embedding, tokens=EXCLUDED.tokens, hash=EXCLUDED.hash
RETURNING id`, c.DocumentID, c.Ordinal, c.Key, c.Text, string(embedding), c.Tokens, c.Hash).Scan(&id)
	return id, err
}

func (d *DB) hasVectorExtension() bool {
	var ok bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='vector')`).Scan(&ok); err != nil {
		return false
	}
	return ok
}

func vectorLiteral(values []float64) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.FormatFloat(value, 'f', 6, 64))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (d *DB) VectorRAGSearch(query []float64, limit int) ([]RAGVectorHit, error) {
	if !d.hasVectorExtension() || len(query) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 5
	}
	rows, err := d.Query(`
SELECT c.id, c.document_id, d.doc_key, c.ordinal, c.chunk_key, COALESCE(c.text,''), c.embedding,
 c.tokens, COALESCE(c.hash,''), c.created_at, 1 - (c.embedding_vector <=> $1::vector) AS score
FROM rag_chunks c JOIN rag_documents d ON d.id=c.document_id
WHERE c.embedding_vector IS NOT NULL
ORDER BY c.embedding_vector <=> $1::vector LIMIT $2`, vectorLiteral(query), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RAGVectorHit, 0)
	for rows.Next() {
		var hit RAGVectorHit
		var embedding string
		if err := rows.Scan(&hit.ID, &hit.DocumentID, &hit.DocKey, &hit.Ordinal, &hit.Key, &hit.Text,
			&embedding, &hit.Tokens, &hit.Hash, &hit.CreatedAt, &hit.Score); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(embedding), &hit.Embedding); err != nil {
			return nil, err
		}
		items = append(items, hit)
	}
	return items, rows.Err()
}

func (d *DB) ListRAGDocuments(limit int) ([]RAGDocument, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, doc_key, COALESCE(title,''), COALESCE(source,''), tags, COALESCE(content_hash,''),
 chunk_count, COALESCE(status,''), created_at, updated_at
FROM rag_documents ORDER BY updated_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RAGDocument, 0)
	for rows.Next() {
		var doc RAGDocument
		var tags string
		if err := rows.Scan(&doc.ID, &doc.Key, &doc.Title, &doc.Source, &tags, &doc.ContentHash,
			&doc.ChunkCount, &doc.Status, &doc.CreatedAt, &doc.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tags), &doc.Tags); err != nil {
			return nil, err
		}
		items = append(items, doc)
	}
	return items, rows.Err()
}

func (d *DB) ListRAGChunks(documentID int64) ([]RAGChunk, error) {
	rows, err := d.Query(`
SELECT id, document_id, ordinal, chunk_key, COALESCE(text,''), embedding, tokens, COALESCE(hash,''), created_at
FROM rag_chunks WHERE document_id=$1 ORDER BY ordinal, id`, documentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RAGChunk, 0)
	for rows.Next() {
		var c RAGChunk
		var embedding string
		if err := rows.Scan(&c.ID, &c.DocumentID, &c.Ordinal, &c.Key, &c.Text, &embedding, &c.Tokens, &c.Hash, &c.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(embedding), &c.Embedding); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

func (d *DB) InsertRAGQueryStat(s *RAGQueryStat) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO rag_query_stats(task_id, query_hash, mode, result_count, score, tokens, cache_hit, latency_ms)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),$4,$5,$6,$7,$8) RETURNING id`,
		s.TaskID, s.QueryHash, s.Mode, s.ResultCount, s.Score, s.Tokens, s.CacheHit, s.LatencyMs).Scan(&id)
	return id, err
}

func (d *DB) RAGStats() (RAGStats, error) {
	var s RAGStats
	err := d.QueryRow(`
SELECT
 (SELECT COUNT(*) FROM rag_documents),
 (SELECT COUNT(*) FROM rag_chunks),
 (SELECT COUNT(*) FROM rag_query_stats),
 (SELECT COUNT(*) FROM rag_query_stats WHERE cache_hit),
 (SELECT COUNT(*) FROM rag_chunks WHERE embedding <> '[]'::jsonb)`).Scan(&s.Documents, &s.Chunks, &s.Queries, &s.CacheHits, &s.EmbeddedChunks)
	return s, err
}

func (d *DB) RecordPromptCache(e *PromptCacheEntry, hit bool) error {
	hits, misses := 0, 1
	if hit {
		hits, misses = 1, 0
	}
	_, err := d.Exec(`
INSERT INTO prompt_cache_entries(cache_key, model, profile_name, task_id, prompt_version,
 input_tokens, cache_read, cache_write, hit_count, miss_count, saved_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)
ON CONFLICT(cache_key) DO UPDATE SET
 model=EXCLUDED.model, profile_name=EXCLUDED.profile_name, task_id=EXCLUDED.task_id,
 prompt_version=EXCLUDED.prompt_version, input_tokens=EXCLUDED.input_tokens,
 cache_read=EXCLUDED.cache_read, cache_write=EXCLUDED.cache_write,
 hit_count=prompt_cache_entries.hit_count+EXCLUDED.hit_count,
 miss_count=prompt_cache_entries.miss_count+EXCLUDED.miss_count,
 saved_tokens=prompt_cache_entries.saved_tokens+EXCLUDED.saved_tokens,
 updated_at=now()`,
		e.Key, e.Model, e.ProfileName, e.TaskID, e.PromptVersion, e.InputTokens, e.CacheRead, e.CacheWrite,
		hits, misses, e.SavedTokens)
	return err
}

func (d *DB) ListPromptCacheEntries(limit int) ([]PromptCacheEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, cache_key, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(task_id,''),
 COALESCE(prompt_version,''), input_tokens, cache_read, cache_write, hit_count, miss_count,
 saved_tokens, created_at, updated_at
FROM prompt_cache_entries ORDER BY updated_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]PromptCacheEntry, 0)
	for rows.Next() {
		var e PromptCacheEntry
		if err := rows.Scan(&e.ID, &e.Key, &e.Model, &e.ProfileName, &e.TaskID, &e.PromptVersion,
			&e.InputTokens, &e.CacheRead, &e.CacheWrite, &e.HitCount, &e.MissCount, &e.SavedTokens,
			&e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

func (d *DB) PromptCacheStats() (PromptCacheStats, error) {
	var s PromptCacheStats
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(hit_count),0), COALESCE(SUM(miss_count),0), COALESCE(SUM(saved_tokens),0)
FROM prompt_cache_entries`).Scan(&s.Entries, &s.Hits, &s.Misses, &s.SavedTokens)
	return s, err
}

func (d *DB) UpsertSemanticCacheEntry(e *SemanticCacheEntry) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO semantic_cache_entries(cache_key, namespace, query, answer, score, tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),$5,$6)
ON CONFLICT(namespace, cache_key) DO UPDATE SET
 query=EXCLUDED.query, answer=EXCLUDED.answer, score=EXCLUDED.score, tokens=EXCLUDED.tokens, updated_at=now()
RETURNING id`, e.Key, e.Namespace, e.Query, e.Answer, e.Score, e.Tokens).Scan(&id)
	return id, err
}

func (d *DB) RecordSemanticCacheHit(key, namespace string, score float64) error {
	_, err := d.Exec(`
UPDATE semantic_cache_entries
SET hit_count=hit_count+1, score=CASE WHEN score=0 THEN $3 ELSE (score+$3)/2 END, updated_at=now()
WHERE namespace=$1 AND cache_key=$2`, namespace, key, score)
	return err
}

func (d *DB) ListSemanticCacheEntries(limit int) ([]SemanticCacheEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, cache_key, COALESCE(namespace,''), COALESCE(query,''), COALESCE(answer,''),
 score, tokens, hit_count, created_at, updated_at
FROM semantic_cache_entries ORDER BY updated_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]SemanticCacheEntry, 0)
	for rows.Next() {
		var e SemanticCacheEntry
		if err := rows.Scan(&e.ID, &e.Key, &e.Namespace, &e.Query, &e.Answer, &e.Score, &e.Tokens,
			&e.HitCount, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

func (d *DB) SemanticCacheStats() (SemanticCacheStats, error) {
	var s SemanticCacheStats
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(hit_count),0), COALESCE(SUM(GREATEST(hit_count,0)*tokens),0)
FROM semantic_cache_entries`).Scan(&s.Entries, &s.Hits, &s.SavedTokens)
	return s, err
}

func (d *DB) InsertLearningSample(s *LearningSample) (int64, error) {
	var metricID any
	if s.MetricID > 0 {
		metricID = s.MetricID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO learning_samples(task_id, metric_id, prompt_version, quality_label, local_tokens,
 actual_tokens, delta_pct, rag_enabled, cache_hit, accepted)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8,$9,$10) RETURNING id`,
		s.TaskID, metricID, s.PromptVersion, s.QualityLabel, s.LocalTokens, s.ActualTokens,
		s.DeltaPct, s.RagEnabled, s.CacheHit, s.Accepted).Scan(&id)
	return id, err
}

func (d *DB) ListLearningSamples(limit int) ([]LearningSample, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, task_id, metric_id, COALESCE(prompt_version,''), COALESCE(quality_label,''),
 local_tokens, actual_tokens, delta_pct, rag_enabled, cache_hit, accepted, created_at
FROM learning_samples ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]LearningSample, 0)
	for rows.Next() {
		var s LearningSample
		if err := rows.Scan(&s.ID, &s.TaskID, &s.MetricID, &s.PromptVersion, &s.QualityLabel,
			&s.LocalTokens, &s.ActualTokens, &s.DeltaPct, &s.RagEnabled, &s.CacheHit, &s.Accepted, &s.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, s)
	}
	return items, rows.Err()
}

func (d *DB) UpsertLearningInsight(i *LearningInsight) (int64, error) {
	var promotedAt any
	if i.PromotedAt != nil && !i.PromotedAt.IsZero() {
		promotedAt = *i.PromotedAt
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO learning_insights(name, rule_condition, action, status, confidence, evaluations, promoted_at)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),$5,$6,$7)
ON CONFLICT(name) DO UPDATE SET
 rule_condition=EXCLUDED.rule_condition, action=EXCLUDED.action, status=EXCLUDED.status,
 confidence=EXCLUDED.confidence, evaluations=EXCLUDED.evaluations, updated_at=now(),
 promoted_at=COALESCE(learning_insights.promoted_at, EXCLUDED.promoted_at)
RETURNING id`, i.Name, i.Condition, i.Action, i.Status, i.Confidence, i.Evaluations, promotedAt).Scan(&id)
	return id, err
}

func (d *DB) ListLearningInsights(limit int) ([]LearningInsight, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, name, COALESCE(rule_condition,''), COALESCE(action,''), COALESCE(status,''),
 confidence, evaluations, created_at, updated_at, promoted_at
FROM learning_insights ORDER BY confidence DESC, name LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]LearningInsight, 0)
	for rows.Next() {
		var i LearningInsight
		if err := rows.Scan(&i.ID, &i.Name, &i.Condition, &i.Action, &i.Status, &i.Confidence,
			&i.Evaluations, &i.CreatedAt, &i.UpdatedAt, &i.PromotedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (d *DB) SetLearningInsightStatus(id int64, status string) error {
	if status == "promoted" {
		_, err := d.Exec(`UPDATE learning_insights SET status=$2, promoted_at=now(), updated_at=now() WHERE id=$1`, id, status)
		return err
	}
	_, err := d.Exec(`UPDATE learning_insights SET status=$2, updated_at=now() WHERE id=$1`, id, status)
	return err
}
