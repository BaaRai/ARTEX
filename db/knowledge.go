package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// KnowledgeSource is one code-owned or operator-enabled upstream collection.
type KnowledgeSource struct {
	Name             string     `json:"name"`
	Kind             string     `json:"kind"`
	URL              string     `json:"url"`
	LicenseNote      string     `json:"license_note,omitempty"`
	Schedule         string     `json:"schedule,omitempty"`
	Enabled          bool       `json:"enabled"`
	ActiveGeneration *string    `json:"active_generation,omitempty"`
	LastSyncState    string     `json:"last_sync_state,omitempty"`
	LastSyncError    string     `json:"last_sync_error,omitempty"`
	LastSyncAt       *time.Time `json:"last_sync_at,omitempty"`
	DocumentCount    int64      `json:"document_count"`
	ChunkCount       int64      `json:"chunk_count"`
	EnrichmentCount  int64      `json:"enrichment_count"`
}

// KnowledgeDocument is one source record in a staged or active generation.
type KnowledgeDocument struct {
	SourceName  string
	ExternalID  string
	Title       string
	URL         string
	ContentType string
	Content     string
	ModifiedAt  *time.Time
	FetchedAt   time.Time
}

type KnowledgeChunk struct {
	Ordinal int
	Text    string
}

type KnowledgeEmbeddingChunk struct {
	ID   int64
	Text string
}

type KnowledgeEntity struct {
	Kind             string
	Key              string
	Label            string
	Data             json.RawMessage
	HilbertIndex     *int64
	HyperbolicCoords []float32
}

type KnowledgeLink struct {
	FromKind string
	FromKey  string
	Relation string
	ToKind   string
	ToKey    string
}

type KnowledgeEnrichment struct {
	Kind       string
	Key        string
	ValueKind  string
	Data       json.RawMessage
	ObservedAt time.Time
}

type KnowledgeSearchQuery struct {
	Text          string
	Source        string
	Limit         int
	Embedding     []float32
	Model         string
	HilbertCenter *int64
	HilbertRadius int64
	HyperbolicKey string
}

type KnowledgeSearchResult struct {
	DocumentID string    `json:"document_id"`
	Title      string    `json:"title"`
	Source     string    `json:"source"`
	URL        string    `json:"url"`
	UpdatedAt  time.Time `json:"updated_at"`
	Match      string    `json:"match"`
	Snippet    string    `json:"snippet"`
}

type KnowledgeAssetMatch struct {
	DocumentID   string  `json:"document_id"`
	CVE          string  `json:"cve"`
	Source       string  `json:"source"`
	URL          string  `json:"url"`
	MatchedValue string  `json:"matched_value"`
	Confidence   float32 `json:"confidence"`
	Status       string  `json:"status"`
}

var serviceProductVersion = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_.+-]{1,63})[ /]v?([0-9]{1,4}(?:\.[0-9a-z_-]+){1,4})\b`)

func knowledgeProductVersionKeys(product, version string) []string {
	normalized := strings.Builder{}
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(product)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			normalized.WriteRune(r)
			lastDash = false
		} else if !lastDash && normalized.Len() > 0 {
			normalized.WriteByte('-')
			lastDash = true
		}
	}
	key := strings.Trim(normalized.String(), "-") + "@" + strings.ToLower(strings.TrimSpace(version))
	if key == "@" || len(key) > 256 {
		return nil
	}
	return []string{key}
}

// SuggestAssetMatches adds low-confidence, source-backed product/version
// candidates to an asset. It never confirms a vulnerability or creates a finding.
func (s *KnowledgeStore) SuggestAssetMatches(ctx context.Context, assetID int64, service string) ([]KnowledgeAssetMatch, error) {
	if assetID <= 0 || len(service) > 4096 {
		return nil, errors.New("invalid asset knowledge query")
	}
	matches := serviceProductVersion.FindAllStringSubmatch(service, -1)
	if len(matches) == 0 {
		return []KnowledgeAssetMatch{}, nil
	}
	aliasSet := make(map[string]struct{})
	needles := make([]string, 0, len(matches))
	seenNeedles := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		if len(match) != 3 {
			continue
		}
		product, version := strings.ToLower(match[1]), strings.ToLower(match[2])
		for _, key := range knowledgeProductVersionKeys(product, version) {
			aliasSet[key] = struct{}{}
		}
		needle := product + " " + version
		if _, exists := seenNeedles[needle]; !exists {
			seenNeedles[needle] = struct{}{}
			needles = append(needles, needle)
		}
	}
	aliases := make([]string, 0, len(aliasSet))
	for key := range aliasSet {
		aliases = append(aliases, key)
	}
	needle := boundedKnowledgeText(strings.Join(needles, ", "), 512)
	rows, err := s.db.QueryContext(ctx, `WITH candidates AS (
		SELECT DISTINCT d.id,d.title,d.source_name,d.url
		FROM knowledge_documents d JOIN knowledge_sources s ON s.name=d.source_name AND s.active_generation=d.generation
		JOIN knowledge_entities p ON p.source_name=d.source_name AND p.generation=d.generation AND p.kind='product_version'
		JOIN knowledge_entity_documents pd ON pd.source_name=p.source_name AND pd.generation=p.generation AND pd.kind=p.kind AND pd.entity_key=p.entity_key AND pd.document_id=d.id
		WHERE d.source_name IN ('cvelist','osv') AND p.entity_key=ANY($1::text[])
		AND EXISTS (SELECT 1 FROM knowledge_entities e JOIN knowledge_entity_documents ed ON ed.source_name=e.source_name AND ed.generation=e.generation AND ed.kind=e.kind AND ed.entity_key=e.entity_key WHERE ed.document_id=d.id AND e.source_name=d.source_name AND e.generation=d.generation AND e.kind='cve')
		ORDER BY d.id LIMIT 20
	) INSERT INTO knowledge_asset_matches(asset_id,document_id,source_name,generation,match_kind,matched_value,confidence,status)
	SELECT $2,c.id,c.source_name,d.generation,'product_version',$3,0.45,'suggested'
	FROM candidates c JOIN knowledge_documents d ON d.id=c.id
	ON CONFLICT(asset_id,document_id,match_kind,matched_value) DO UPDATE SET observed_at=now()
		RETURNING document_id,source_name,matched_value,confidence,status`, aliases, assetID, needle)
	if err != nil {
		return nil, err
	}
	out := []KnowledgeAssetMatch{}
	for rows.Next() {
		var v KnowledgeAssetMatch
		if err := rows.Scan(&v.DocumentID, &v.Source, &v.MatchedValue, &v.Confidence, &v.Status); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	// Copy the source-backed suggestions onto the asset JSON consumed by
	// list_assets and planner/worker context. They remain explicitly marked as
	// suggested; this never upgrades a match into a finding.
	visible, err := s.AssetMatches(ctx, assetID)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(visible)
	if err != nil {
		return nil, err
	}
	if _, err = s.db.ExecContext(ctx, `UPDATE assets SET extra=jsonb_set(COALESCE(extra,'{}'::jsonb),'{knowledge_suggestions}',$2::jsonb,true) WHERE id=$1`, assetID, encoded); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *KnowledgeStore) AssetMatches(ctx context.Context, assetID int64) ([]KnowledgeAssetMatch, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT m.document_id::text,e.entity_key,m.source_name,d.url,m.matched_value,m.confidence,m.status
		FROM knowledge_asset_matches m JOIN knowledge_documents d ON d.id=m.document_id AND d.generation=m.generation
		JOIN knowledge_sources s ON s.name=m.source_name AND s.active_generation=m.generation
		LEFT JOIN knowledge_entity_documents ed ON ed.document_id=d.id AND ed.source_name=d.source_name AND ed.generation=d.generation AND ed.kind='cve'
		LEFT JOIN knowledge_entities e ON e.source_name=ed.source_name AND e.generation=ed.generation AND e.kind=ed.kind AND e.entity_key=ed.entity_key
		WHERE m.asset_id=$1 AND m.status='suggested' ORDER BY m.confidence DESC,m.observed_at DESC LIMIT 20`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeAssetMatch{}
	for rows.Next() {
		var v KnowledgeAssetMatch
		if err := rows.Scan(&v.DocumentID, &v.CVE, &v.Source, &v.URL, &v.MatchedValue, &v.Confidence, &v.Status); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// AssetMatchesForTask checks task scope and reads suggestions in one statement,
// so a concurrent asset reassignment cannot race authorization and disclosure.
func (s *KnowledgeStore) AssetMatchesForTask(ctx context.Context, taskID, assetID int64) ([]KnowledgeAssetMatch, bool, error) {
	if taskID <= 0 {
		matches, err := s.AssetMatches(ctx, assetID)
		return matches, err == nil, err
	}
	rows, err := s.db.QueryContext(ctx, `WITH `+scopeTargetCTE+`, allowed AS (
		SELECT id FROM assets WHERE id=$2 AND id IN (SELECT id FROM target)
	) SELECT EXISTS(SELECT 1 FROM allowed),COALESCE(m.document_id::text,''),COALESCE(e.entity_key,''),
		COALESCE(m.source_name,''),COALESCE(d.url,''),COALESCE(m.matched_value,''),COALESCE(m.confidence,0),COALESCE(m.status,'')
	FROM (VALUES(1)) seed LEFT JOIN knowledge_asset_matches m ON m.asset_id=$2 AND m.status='suggested'
		AND EXISTS(SELECT 1 FROM allowed)
	LEFT JOIN knowledge_documents d ON d.id=m.document_id AND d.generation=m.generation
	LEFT JOIN knowledge_sources s ON s.name=m.source_name AND s.active_generation=m.generation
	LEFT JOIN knowledge_entity_documents ed ON ed.document_id=d.id AND ed.source_name=d.source_name AND ed.generation=d.generation AND ed.kind='cve'
	LEFT JOIN knowledge_entities e ON e.source_name=ed.source_name AND e.generation=ed.generation AND e.kind=ed.kind AND e.entity_key=ed.entity_key
	WHERE m.document_id IS NULL OR s.name IS NOT NULL ORDER BY m.confidence DESC,m.observed_at DESC LIMIT 20`, taskID, assetID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []KnowledgeAssetMatch{}
	inScope := false
	for rows.Next() {
		var allowed bool
		var v KnowledgeAssetMatch
		if err := rows.Scan(&allowed, &v.DocumentID, &v.CVE, &v.Source, &v.URL, &v.MatchedValue, &v.Confidence, &v.Status); err != nil {
			return nil, false, err
		}
		inScope = allowed
		if v.DocumentID != "" {
			out = append(out, v)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, inScope, nil
}

type KnowledgeGraphNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Label  string `json:"label"`
	Source string `json:"source"`
	URL    string `json:"url,omitempty"`
}
type KnowledgeGraphEdge struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	Relation string `json:"relation"`
}
type KnowledgeGraph struct {
	Nodes []KnowledgeGraphNode `json:"nodes"`
	Edges []KnowledgeGraphEdge `json:"edges"`
}

// Search uses exact entity identifiers first, then PostgreSQL full-text search.
// It intentionally has no embedding or external model dependency.
func (s *KnowledgeStore) Search(ctx context.Context, q KnowledgeSearchQuery) ([]KnowledgeSearchResult, error) {
	q.Text = strings.TrimSpace(q.Text)
	if utf8.RuneCountInString(q.Text) > 1000 || len(q.Source) > 63 {
		return nil, errors.New("knowledge search query or source exceeds limits")
	}
	if q.Limit < 1 {
		q.Limit = 8
	}
	if q.Limit > 30 {
		q.Limit = 30
	}
	if q.Text == "" {
		return []KnowledgeSearchResult{}, nil
	}
	// Each channel needs a wider candidate pool than the final answer. Fusing
	// only the top N from each source makes a single-channel rank-1 result too
	// dominant and hides documents that agree across lexical and vector search.
	candidateLimit := q.Limit * 4
	if candidateLimit < 20 {
		candidateLimit = 20
	}
	if candidateLimit > 100 {
		candidateLimit = 100
	}
	cacheEpoch := sharedKnowledgeLRU.generation()
	cacheKey := knowledgeCacheKey(q, cacheEpoch)
	if cached, ok := sharedKnowledgeLRU.get(cacheKey); ok {
		return cached, nil
	}
	rows, err := s.db.QueryContext(ctx, `WITH exact AS (
 SELECT DISTINCT d.id,d.title,d.source_name,d.url,d.fetched_at,1000000::float8 AS rank, left(d.content,1200) AS snippet
 FROM knowledge_entities e JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation
 JOIN knowledge_entity_documents ed ON ed.source_name=e.source_name AND ed.generation=e.generation AND ed.kind=e.kind AND ed.entity_key=e.entity_key
 JOIN knowledge_documents d ON d.id=ed.document_id AND d.generation=s.active_generation
 WHERE lower(e.entity_key)=lower($1) AND ($2='' OR d.source_name=$2)
), fulltext_ranked AS (
 SELECT DISTINCT ON (d.id) d.id,d.title,d.source_name,d.url,d.fetched_at,
 GREATEST(ts_rank_cd(to_tsvector('simple',c.body),plainto_tsquery('simple',$1)),ts_rank_cd(to_tsvector('simple',c.body),websearch_to_tsquery('simple',$1))) AS rank,
 left(ts_headline('simple',c.body,websearch_to_tsquery('simple',$1),'MaxFragments=2,MaxWords=45,MinWords=12'),1200) AS snippet
 FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id
 JOIN knowledge_sources s ON s.name=d.source_name AND s.active_generation=d.generation
 WHERE ($2='' OR d.source_name=$2) AND (to_tsvector('simple',c.body) @@ plainto_tsquery('simple',$1) OR to_tsvector('simple',c.body) @@ websearch_to_tsquery('simple',$1))
 ORDER BY d.id,rank DESC
), fulltext AS (SELECT * FROM fulltext_ranked ORDER BY rank DESC,id LIMIT $3
), combined AS (SELECT * FROM exact UNION ALL SELECT f.* FROM fulltext f WHERE NOT EXISTS (SELECT 1 FROM exact e WHERE e.id=f.id))
		SELECT id,title,source_name,url,fetched_at,rank,snippet FROM combined ORDER BY rank DESC,id LIMIT $3`, q.Text, q.Source, candidateLimit)
	if err != nil {
		return nil, err
	}
	out := []KnowledgeSearchResult{}
	for rows.Next() {
		var v KnowledgeSearchResult
		var score float64
		if err := rows.Scan(&v.DocumentID, &v.Title, &v.Source, &v.URL, &v.UpdatedAt, &score, &v.Snippet); err != nil {
			return nil, err
		}
		if score >= 1_000_000 {
			v.Match = "exact_id"
		} else {
			v.Match = "full_text"
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	extra, err := s.exactEnrichments(ctx, q.Text, q.Source, candidateLimit)
	if err != nil {
		return nil, err
	}
	channels := [][]KnowledgeSearchResult{append(extra, out...)}
	if len(q.Embedding) > 0 && q.Model != "" {
		vectorQuery := q
		vectorQuery.Limit = candidateLimit
		vector, vectorErr := s.vectorSearch(ctx, vectorQuery)
		if vectorErr != nil {
			// Vector search is an accelerator. A missing extension or index never
			// makes core exact/full-text knowledge unavailable.
			if !optionalVectorUnavailable(vectorErr) {
				return nil, vectorErr
			}
		} else {
			channels = append(channels, vector)
		}
	}
	if q.HilbertCenter != nil && q.HilbertRadius > 0 {
		curveQuery := q
		curveQuery.Limit = candidateLimit
		curve, curveErr := s.curveSearch(ctx, curveQuery)
		if curveErr != nil {
			return nil, curveErr
		}
		channels = append(channels, curve)
	}
	if q.HyperbolicKey != "" {
		hyperbolicQuery := q
		hyperbolicQuery.Limit = candidateLimit
		hyperbolic, hyperbolicErr := s.hyperbolicSearch(ctx, hyperbolicQuery)
		if hyperbolicErr != nil {
			return nil, hyperbolicErr
		}
		channels = append(channels, hyperbolic)
	}
	out = reciprocalRankFuse(channels, q.Limit)
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	sharedKnowledgeLRU.put(cacheKey, out, cacheEpoch)
	return out, nil
}

func (s *KnowledgeStore) hyperbolicSearch(ctx context.Context, q KnowledgeSearchQuery) ([]KnowledgeSearchResult, error) {
	var centerJSON string
	err := s.db.QueryRowContext(ctx, `SELECT array_to_json(e.hyperbolic_coords)::text FROM knowledge_entities e
		JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation
		WHERE e.kind='cwe' AND upper(e.entity_key)=upper($1) AND e.hyperbolic_coords IS NOT NULL LIMIT 1`, q.HyperbolicKey).Scan(&centerJSON)
	if err == sql.ErrNoRows {
		return []KnowledgeSearchResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	var center []float32
	if err = json.Unmarshal([]byte(centerJSON), &center); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.id,d.title,d.source_name,d.url,d.fetched_at,left(d.content,1200),array_to_json(e.hyperbolic_coords)::text
		FROM knowledge_entities e JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation
		JOIN knowledge_entity_documents ed ON ed.source_name=e.source_name AND ed.generation=e.generation AND ed.kind=e.kind AND ed.entity_key=e.entity_key
		JOIN knowledge_documents d ON d.id=ed.document_id AND d.generation=e.generation
		WHERE e.hyperbolic_coords IS NOT NULL AND ($1='' OR d.source_name=$1) LIMIT 5000`, q.Source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type item struct {
		result   KnowledgeSearchResult
		distance float64
	}
	items := []item{}
	bestByDocument := make(map[string]item)
	for rows.Next() {
		var v KnowledgeSearchResult
		var encoded string
		if err := rows.Scan(&v.DocumentID, &v.Title, &v.Source, &v.URL, &v.UpdatedAt, &v.Snippet, &encoded); err != nil {
			return nil, err
		}
		var coords []float32
		if err := json.Unmarshal([]byte(encoded), &coords); err != nil {
			continue
		}
		distance := poincareDistance(center, coords)
		if math.IsNaN(distance) || math.IsInf(distance, 0) {
			continue
		}
		v.Match = "hyperbolic"
		candidate := item{v, distance}
		if current, ok := bestByDocument[v.DocumentID]; !ok || distance < current.distance {
			bestByDocument[v.DocumentID] = candidate
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, candidate := range bestByDocument {
		items = append(items, candidate)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].distance < items[j].distance })
	if len(items) > q.Limit {
		items = items[:q.Limit]
	}
	out := make([]KnowledgeSearchResult, len(items))
	for i, v := range items {
		out[i] = v.result
	}
	return out, nil
}

func poincareDistance(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return math.Inf(1)
	}
	var delta, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		delta += (x - y) * (x - y)
		na += x * x
		nb += y * y
	}
	if na >= 1 || nb >= 1 {
		return math.Inf(1)
	}
	return math.Acosh(1 + 2*delta/((1-na)*(1-nb)))
}

func (s *KnowledgeStore) curveSearch(ctx context.Context, q KnowledgeSearchQuery) ([]KnowledgeSearchResult, error) {
	if q.HilbertRadius < 0 {
		return nil, errors.New("invalid Hilbert search radius")
	}
	rows, err := s.db.QueryContext(ctx, `WITH candidates AS (
		SELECT DISTINCT ON (d.id) d.id,d.title,d.source_name,d.url,d.fetched_at,left(d.content,1200) AS snippet,e.hilbert_index
		FROM knowledge_entities e JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation
		JOIN knowledge_entity_documents ed ON ed.source_name=e.source_name AND ed.generation=e.generation AND ed.kind=e.kind AND ed.entity_key=e.entity_key
		JOIN knowledge_documents d ON d.id=ed.document_id AND d.generation=e.generation
		WHERE e.hilbert_index BETWEEN $1-$2 AND $1+$2 AND ($3='' OR d.source_name=$3)
		ORDER BY d.id,abs(e.hilbert_index-$1)
	) SELECT id,title,source_name,url,fetched_at,snippet,hilbert_index FROM candidates
		ORDER BY abs(hilbert_index-$1),id LIMIT $4`, *q.HilbertCenter, q.HilbertRadius, q.Source, q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeSearchResult{}
	for rows.Next() {
		var v KnowledgeSearchResult
		var key int64
		if err := rows.Scan(&v.DocumentID, &v.Title, &v.Source, &v.URL, &v.UpdatedAt, &v.Snippet, &key); err != nil {
			return nil, err
		}
		v.Match = "hilbert"
		out = append(out, v)
	}
	return out, rows.Err()
}

func vectorLiteral(values []float32) (string, error) {
	if len(values) != 384 {
		return "", errors.New("knowledge embedding must have 384 dimensions")
	}
	parts := make([]string, len(values))
	for i, v := range values {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return "", errors.New("knowledge embedding contains non-finite values")
		}
		parts[i] = strconv.FormatFloat(float64(v), 'g', -1, 32)
	}
	return "[" + strings.Join(parts, ",") + "]", nil
}

func (s *KnowledgeStore) PutEmbeddings(ctx context.Context, generation, source, externalID, model string, ordinals []int, vectors [][]float32) error {
	if len(ordinals) != len(vectors) || model == "" || len(model) > 128 {
		return errors.New("invalid knowledge embeddings batch")
	}
	for i, vector := range vectors {
		literal, err := vectorLiteral(vector)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO knowledge_embeddings(chunk_id,model,embedding)
			SELECT c.id,$4,$5::halfvec FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id
			WHERE d.source_name=$1 AND d.generation=$2::uuid AND d.external_id=$3 AND c.ordinal=$6
			ON CONFLICT(chunk_id) DO UPDATE SET model=EXCLUDED.model,embedding=EXCLUDED.embedding,updated_at=now()`,
			source, generation, externalID, model, literal, ordinals[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *KnowledgeStore) PendingEmbeddingChunks(ctx context.Context, model, sourceName string, limit int) ([]KnowledgeEmbeddingChunk, error) {
	if limit < 1 || limit > 256 {
		limit = 128
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.id,c.body FROM knowledge_chunks c
		JOIN knowledge_documents d ON d.id=c.document_id
		JOIN knowledge_sources s ON s.name=d.source_name AND s.active_generation=d.generation
		LEFT JOIN knowledge_embeddings e ON e.chunk_id=c.id AND e.model=$1
		WHERE e.chunk_id IS NULL AND ($2='' OR d.source_name=$2) ORDER BY c.id LIMIT $3`, model, sourceName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeEmbeddingChunk{}
	for rows.Next() {
		var v KnowledgeEmbeddingChunk
		if err := rows.Scan(&v.ID, &v.Text); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *KnowledgeStore) PutChunkEmbeddings(ctx context.Context, model string, chunks []KnowledgeEmbeddingChunk, vectors [][]float32) error {
	if len(chunks) != len(vectors) || model == "" || len(model) > 128 {
		return errors.New("invalid knowledge embeddings batch")
	}
	for i, chunk := range chunks {
		literal, err := vectorLiteral(vectors[i])
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO knowledge_embeddings(chunk_id,model,embedding) VALUES($1,$2,$3::halfvec)
			ON CONFLICT(chunk_id) DO UPDATE SET model=EXCLUDED.model,embedding=EXCLUDED.embedding,updated_at=now()`, chunk.ID, model, literal); err != nil {
			return err
		}
	}
	return nil
}

func (s *KnowledgeStore) vectorSearch(ctx context.Context, q KnowledgeSearchQuery) ([]KnowledgeSearchResult, error) {
	literal, err := vectorLiteral(q.Embedding)
	if err != nil {
		return nil, err
	}
	candidateLimit := q.Limit * 8
	if candidateLimit < 64 {
		candidateLimit = 64
	}
	rows, err := s.db.QueryContext(ctx, `WITH nearest_chunks AS (
		SELECT d.id,d.title,d.source_name,d.url,d.fetched_at,left(c.body,1200) AS snippet,
		1-(e.embedding <=> $1::halfvec) AS similarity,e.embedding <=> $1::halfvec AS distance
		FROM knowledge_embeddings e JOIN knowledge_chunks c ON c.id=e.chunk_id
		JOIN knowledge_documents d ON d.id=c.document_id
		JOIN knowledge_sources s ON s.name=d.source_name AND s.active_generation=d.generation
		WHERE e.model=$2 AND ($3='' OR d.source_name=$3)
		ORDER BY e.embedding <=> $1::halfvec LIMIT $5
	), ranked AS (
		SELECT DISTINCT ON (id) id,title,source_name,url,fetched_at,snippet,similarity
		FROM nearest_chunks ORDER BY id,distance
	) SELECT id,title,source_name,url,fetched_at,snippet,similarity FROM ranked
	ORDER BY similarity DESC,id LIMIT $4`, literal, q.Model, q.Source, q.Limit, candidateLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeSearchResult{}
	for rows.Next() {
		var v KnowledgeSearchResult
		var score float64
		if err := rows.Scan(&v.DocumentID, &v.Title, &v.Source, &v.URL, &v.UpdatedAt, &v.Snippet, &score); err != nil {
			return nil, err
		}
		v.Match = "vector"
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func optionalVectorUnavailable(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42704", "42P01", "42883": // missing halfvec type/table/operator from optional pgvector installation
			return true
		}
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "knowledge_embeddings") || strings.Contains(message, "halfvec") || strings.Contains(message, "vector")
}

func reciprocalRankFuse(channels [][]KnowledgeSearchResult, limit int) []KnowledgeSearchResult {
	type ranked struct {
		v       KnowledgeSearchResult
		score   float64
		matches map[string]bool
	}
	byID := map[string]*ranked{}
	for _, list := range channels {
		seen := make(map[string]bool, len(list))
		for rank, v := range list {
			key := v.DocumentID
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			x := byID[key]
			if x == nil {
				x = &ranked{v: v, matches: map[string]bool{}}
				byID[key] = x
			}
			if v.Match != "" {
				x.matches[v.Match] = true
			}
			x.score += 1 / float64(60+rank+1)
			if v.Match == "exact_id" {
				x.score += 1
			}
			if x.v.Match != "exact_id" && (v.Match == "vector" || x.v.Match == "") {
				x.v = v
			}
		}
	}
	out := make([]ranked, 0, len(byID))
	for _, x := range byID {
		if len(x.matches) > 1 && !x.matches["exact_id"] {
			x.v.Match = "hybrid"
		}
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].score > out[j].score })
	if len(out) > limit {
		out = out[:limit]
	}
	result := make([]KnowledgeSearchResult, len(out))
	for i, x := range out {
		result[i] = x.v
	}
	return result
}

func (s *KnowledgeStore) exactEnrichments(ctx context.Context, key, source string, limit int) ([]KnowledgeSearchResult, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT e.source_name,e.enrichment_kind,e.entity_key,e.data::text,e.observed_at,s.url FROM knowledge_entity_enrichments e JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation WHERE lower(e.entity_key)=lower($1) AND ($2='' OR e.source_name=$2) ORDER BY e.observed_at DESC LIMIT $3`, key, source, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeSearchResult{}
	for rows.Next() {
		var src, kind, entity, data, url string
		var at time.Time
		if err := rows.Scan(&src, &kind, &entity, &data, &at, &url); err != nil {
			return nil, err
		}
		out = append(out, KnowledgeSearchResult{DocumentID: src + ":" + kind + ":" + entity, Title: kind + " for " + entity, Source: src, URL: url, UpdatedAt: at, Match: "exact_id", Snippet: data})
	}
	return out, rows.Err()
}

// Graph returns a bounded current-generation graph, optionally centered on an exact ID.
func (s *KnowledgeStore) Graph(ctx context.Context, center string, limit int, kinds ...string) (KnowledgeGraph, error) {
	if limit < 1 {
		limit = 120
	}
	if limit > 250 {
		limit = 250
	}
	center = strings.TrimSpace(center)
	kind := ""
	if len(kinds) > 0 {
		kind = strings.ToLower(strings.TrimSpace(kinds[0]))
	}
	rows, err := s.db.QueryContext(ctx, `WITH current AS (
 SELECT DISTINCT ON (e.source_name,e.kind,e.entity_key) e.source_name,e.kind,e.entity_key,e.label,coalesce(d.url,'') AS url,e.kind||':'||e.entity_key AS id
 FROM knowledge_entities e JOIN knowledge_sources s ON s.name=e.source_name AND s.active_generation=e.generation
	 LEFT JOIN knowledge_entity_documents ed ON ed.source_name=e.source_name AND ed.generation=e.generation AND ed.kind=e.kind AND ed.entity_key=e.entity_key
	 LEFT JOIN knowledge_documents d ON d.id=ed.document_id AND d.generation=e.generation
 WHERE ($3='' OR e.kind=$3)
 ORDER BY e.source_name,e.kind,e.entity_key,d.id
), live_links AS (
 SELECT l.from_kind||':'||l.from_key AS src,l.to_kind||':'||l.to_key AS dst,l.relation
 FROM knowledge_entity_links l JOIN knowledge_sources s ON s.name=l.source_name AND s.active_generation=l.generation
 WHERE NOT (lower(l.from_kind)='cwe' AND lower(l.to_kind)='cwe')
 UNION
 SELECT DISTINCT 'cve:'||cve.entity_key,'cwe:'||cwe.entity_key,'mentions'
 FROM knowledge_entity_documents cve
 JOIN knowledge_entity_documents cwe ON cwe.source_name=cve.source_name AND cwe.generation=cve.generation AND cwe.document_id=cve.document_id
 JOIN knowledge_sources s ON s.name=cve.source_name AND s.active_generation=cve.generation
 WHERE $1<>'' AND cve.kind='cve' AND cwe.kind='cwe'
   AND (upper(cwe.entity_key)=upper($1) OR upper('cwe:'||cwe.entity_key)=upper($1)
     OR upper(cve.entity_key)=upper($1) OR upper('cve:'||cve.entity_key)=upper($1))
 UNION
 SELECT DISTINCT 'cve:'||cve.entity_key,'ghsa:'||ghsa.entity_key,'mentions'
 FROM knowledge_entity_documents cve
 JOIN knowledge_entity_documents ghsa ON ghsa.source_name=cve.source_name AND ghsa.generation=cve.generation AND ghsa.document_id=cve.document_id
 JOIN knowledge_sources s ON s.name=cve.source_name AND s.active_generation=cve.generation
 WHERE $1<>'' AND cve.kind='cve' AND ghsa.kind='ghsa'
   AND (upper(ghsa.entity_key)=upper($1) OR upper('ghsa:'||ghsa.entity_key)=upper($1)
     OR upper(cve.entity_key)=upper($1) OR upper('cve:'||cve.entity_key)=upper($1))
), picked_ids AS (
 SELECT id FROM current WHERE ($1='' AND id IN (
   SELECT c.id FROM current c LEFT JOIN live_links l ON c.id=l.src OR c.id=l.dst
   GROUP BY c.id ORDER BY count(l.src) DESC,md5(c.id) LIMIT $2))
 UNION SELECT c.id FROM current c WHERE $1<>'' AND (upper(c.entity_key)=upper($1) OR upper(c.id)=upper($1))
 UNION SELECT c.id FROM current c JOIN live_links l ON c.id=l.src OR c.id=l.dst
   WHERE $1<>'' AND (upper(l.src)=upper($1) OR upper(l.dst)=upper($1) OR upper(split_part(l.src,':',2))=upper($1) OR upper(split_part(l.dst,':',2))=upper($1)) LIMIT $2
), picked AS (SELECT * FROM current WHERE id IN (SELECT id FROM picked_ids) LIMIT $2), edges AS (
 SELECT l.src,l.dst,l.relation FROM live_links l WHERE l.src IN (SELECT id FROM picked) AND l.dst IN (SELECT id FROM picked) LIMIT 500
)
SELECT 'n',p.source_name,p.kind,p.entity_key,p.label,p.url,'','','' FROM picked p
UNION ALL SELECT 'e','','','','','',e.src,e.dst,e.relation FROM edges e
`, center, limit, kind)
	if err != nil {
		return KnowledgeGraph{}, err
	}
	defer rows.Close()
	g := KnowledgeGraph{Nodes: []KnowledgeGraphNode{}, Edges: []KnowledgeGraphEdge{}}
	seen := map[string]bool{}
	for rows.Next() {
		var typ, source, kind, key, label, url, from, to, rel string
		if err := rows.Scan(&typ, &source, &kind, &key, &label, &url, &from, &to, &rel); err != nil {
			return g, err
		}
		if typ == "n" {
			id := kind + ":" + key
			if !seen[id] {
				g.Nodes = append(g.Nodes, KnowledgeGraphNode{id, kind, key, label, source, url})
				seen[id] = true
			}
		} else {
			g.Edges = append(g.Edges, KnowledgeGraphEdge{from + "-" + rel + "-" + to, from, to, rel})
		}
	}
	return g, rows.Err()
}

// KnowledgeStore persists versioned knowledge without linking it to task graph nodes.
type KnowledgeStore struct{ db *DB }

func (d *DB) Knowledge() *KnowledgeStore { return &KnowledgeStore{db: d} }
func (s *ExplorationStore) Knowledge() *KnowledgeStore {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Knowledge()
}

func (s *KnowledgeStore) VectorAvailable(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("knowledge store is not configured")
	}
	var available bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='vector') AND to_regclass('knowledge_embeddings') IS NOT NULL`).Scan(&available)
	return available, err
}

func (s *KnowledgeStore) EnsureSource(ctx context.Context, source KnowledgeSource) error {
	if s == nil || s.db == nil {
		return errors.New("knowledge store is not configured")
	}
	source.Name = strings.TrimSpace(source.Name)
	source.Kind = strings.TrimSpace(source.Kind)
	source.URL = strings.TrimSpace(source.URL)
	if source.Name == "" || source.Kind == "" || source.URL == "" {
		return errors.New("knowledge source name, kind, and URL are required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO knowledge_sources(name,kind,url,license_note,schedule,enabled)
		VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(name) DO UPDATE SET
		kind=EXCLUDED.kind,url=EXCLUDED.url,license_note=EXCLUDED.license_note,schedule=EXCLUDED.schedule`,
		source.Name, source.Kind, source.URL, source.LicenseNote, source.Schedule, source.Enabled)
	return err
}

func (s *KnowledgeStore) SetSourceEnabled(ctx context.Context, name string, enabled bool) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE knowledge_sources SET enabled=$2 WHERE name=$1`, strings.TrimSpace(name), enabled)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n != 0, err
}

// SetSourcesEnabled changes a source batch atomically. The caller can safely
// reserve background work first without leaving a partial enablement behind if
// one source update fails.
func (s *KnowledgeStore) SetSourcesEnabled(ctx context.Context, names []string, enabled bool) error {
	if s == nil || s.db == nil {
		return errors.New("knowledge store is not configured")
	}
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name = strings.TrimSpace(name); name != "" {
			set[name] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	values := make([]string, 0, len(set))
	for name := range set {
		values = append(values, name)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := tx.ExecContext(ctx, `UPDATE knowledge_sources SET enabled=$2 WHERE name=ANY($1::text[])`, values, enabled)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if int(updated) != len(set) {
		return errors.New("knowledge source set changed during sync setup")
	}
	return tx.Commit()
}

func (s *KnowledgeStore) ListSources(ctx context.Context) ([]KnowledgeSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.name,s.kind,s.url,s.license_note,s.schedule,s.enabled,
		 s.active_generation,latest.state,latest.finished_at,coalesce(latest.error,''),
		(SELECT count(*) FROM knowledge_documents d WHERE d.source_name=s.name AND d.generation=s.active_generation),
		(SELECT count(*) FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id
		 WHERE d.source_name=s.name AND d.generation=s.active_generation),
		(SELECT count(*) FROM knowledge_entity_enrichments e WHERE e.source_name=s.name AND e.generation=s.active_generation)
		FROM knowledge_sources s LEFT JOIN LATERAL (
			SELECT r.state,r.finished_at,r.error FROM knowledge_sync_runs r WHERE r.source_name=s.name ORDER BY r.started_at DESC LIMIT 1
		) latest ON true ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeSource
	for rows.Next() {
		var item KnowledgeSource
		var generation, state sql.NullString
		var lastSync sql.NullTime
		if err := rows.Scan(&item.Name, &item.Kind, &item.URL, &item.LicenseNote, &item.Schedule, &item.Enabled,
			&generation, &state, &lastSync, &item.LastSyncError, &item.DocumentCount, &item.ChunkCount, &item.EnrichmentCount); err != nil {
			return nil, err
		}
		if generation.Valid {
			item.ActiveGeneration = &generation.String
		}
		if state.Valid {
			item.LastSyncState = state.String
		}
		if lastSync.Valid {
			item.LastSyncAt = &lastSync.Time
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *KnowledgeStore) BeginSync(ctx context.Context, sourceName string) (string, error) {
	var generation string
	err := s.db.QueryRowContext(ctx, `INSERT INTO knowledge_sync_runs(source_name,state)
		SELECT name,'running' FROM knowledge_sources WHERE name=$1 AND enabled
		RETURNING generation::text`, strings.TrimSpace(sourceName)).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("knowledge source %q is missing or disabled", sourceName)
	}
	return generation, err
}

// KnowledgeSyncLease holds a PostgreSQL session advisory lock for one source.
// It coordinates server replicas, CLI imports and restart recovery without a
// schema migration.
type KnowledgeSyncLease struct {
	conn *sql.Conn
	name string
	once sync.Once
}

func (l *KnowledgeSyncLease) Release() {
	if l == nil || l.conn == nil {
		return
	}
	l.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = l.conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended('artex:knowledge-sync:' || $1,0))`, l.name)
		_ = l.conn.Close()
	})
}

func (s *KnowledgeStore) TrySyncLock(ctx context.Context, sourceName string) (*KnowledgeSyncLease, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, errors.New("knowledge store is not configured")
	}
	name := strings.TrimSpace(sourceName)
	if name == "" {
		return nil, false, errors.New("knowledge source name is required")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, false, err
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended('artex:knowledge-sync:' || $1,0))`, name).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if !acquired {
		_ = conn.Close()
		return nil, false, nil
	}
	return &KnowledgeSyncLease{conn: conn, name: name}, true, nil
}

// RecoverInterruptedSyncs marks running imports failed only when their source
// advisory lock is available. A live import in another process keeps its lock;
// a crashed process releases it when PostgreSQL closes its session.
func (s *KnowledgeStore) RecoverInterruptedSyncs(ctx context.Context, staleAfter time.Duration) (int64, error) {
	if staleAfter < 0 {
		return 0, errors.New("knowledge sync stale duration cannot be negative")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT source_name FROM knowledge_sync_runs WHERE state='running'
		AND started_at < now()-($1 * interval '1 second')`, staleAfter.Seconds())
	if err != nil {
		return 0, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return 0, err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	var recovered int64
	for _, name := range names {
		lease, acquired, err := s.TrySyncLock(ctx, name)
		if err != nil {
			return recovered, err
		}
		if !acquired {
			continue
		}
		result, err := lease.conn.ExecContext(ctx, `UPDATE knowledge_sync_runs SET state='failed',
			error='sync interrupted by ARTEX restart',finished_at=now()
			WHERE source_name=$1 AND state='running' AND started_at < now()-($2 * interval '1 second')`, name, staleAfter.Seconds())
		lease.Release()
		if err != nil {
			return recovered, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return recovered, err
		}
		recovered += count
	}
	return recovered, nil
}

func (s *KnowledgeStore) PutDocument(ctx context.Context, generation string, doc KnowledgeDocument, chunks []KnowledgeChunk, entities []KnowledgeEntity, links []KnowledgeLink) error {
	if s == nil || s.db == nil {
		return errors.New("knowledge store is not configured")
	}
	if doc.SourceName == "" || doc.ExternalID == "" || len(doc.Content) > 16*1024*1024 || len(chunks) > 4096 {
		return errors.New("knowledge document exceeds bounds or lacks identity")
	}
	doc.ExternalID = boundedKnowledgeKey(doc.ExternalID, 512)
	doc.Title = boundedKnowledgeText(doc.Title, 512)
	doc.URL = boundedKnowledgeText(doc.URL, 2048)
	doc.ContentType = boundedKnowledgeText(doc.ContentType, 128)
	for _, chunk := range chunks {
		if chunk.Ordinal < 0 || len(chunk.Text) == 0 || len(chunk.Text) > 16*1024 {
			return errors.New("knowledge chunk exceeds bounds")
		}
	}
	contentType := doc.ContentType
	if contentType == "" {
		contentType = "text/plain"
	}
	fetched := doc.FetchedAt
	if fetched.IsZero() {
		fetched = time.Now().UTC()
	}
	digest := sha256.Sum256([]byte(doc.Content))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var documentID int64
	err = tx.QueryRowContext(ctx, `INSERT INTO knowledge_documents(source_name,generation,external_id,title,url,content_type,content,content_hash,modified_at,fetched_at)
		SELECT r.source_name,r.generation,$3,$4,$5,$6,$7,$8,$9,$10 FROM knowledge_sync_runs r
		WHERE r.generation=$1::uuid AND r.state='running' AND r.source_name=$2
		ON CONFLICT(source_name,generation,external_id) DO UPDATE SET title=EXCLUDED.title,url=EXCLUDED.url,
		content_type=EXCLUDED.content_type,content=EXCLUDED.content,content_hash=EXCLUDED.content_hash,
		modified_at=EXCLUDED.modified_at,fetched_at=EXCLUDED.fetched_at RETURNING id`,
		generation, doc.SourceName, doc.ExternalID, doc.Title, doc.URL, contentType, doc.Content, digest[:], doc.ModifiedAt, fetched).Scan(&documentID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("knowledge sync generation is not active for this source")
	}
	if err != nil {
		return err
	}
	for _, table := range []string{"knowledge_chunks", "knowledge_entity_links"} {
		query := "DELETE FROM " + table + " WHERE document_id=$1"
		if _, err := tx.ExecContext(ctx, query, documentID); err != nil {
			return err
		}
	}
	detachedRows, err := tx.QueryContext(ctx, `DELETE FROM knowledge_entity_documents WHERE document_id=$1
		RETURNING source_name,generation,kind,entity_key`, documentID)
	if err != nil {
		return err
	}
	type detachedEntity struct{ source, generation, kind, key string }
	var detached []detachedEntity
	for detachedRows.Next() {
		var item detachedEntity
		if err := detachedRows.Scan(&item.source, &item.generation, &item.kind, &item.key); err != nil {
			detachedRows.Close()
			return err
		}
		detached = append(detached, item)
	}
	if err := detachedRows.Err(); err != nil {
		detachedRows.Close()
		return err
	}
	if err := detachedRows.Close(); err != nil {
		return err
	}
	for _, item := range detached {
		if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_entities e
			WHERE e.source_name=$1 AND e.generation=$2::uuid AND e.kind=$3 AND e.entity_key=$4
			AND NOT EXISTS (SELECT 1 FROM knowledge_entity_documents ed
				WHERE ed.source_name=e.source_name AND ed.generation=e.generation
				AND ed.kind=e.kind AND ed.entity_key=e.entity_key)`, item.source, item.generation, item.kind, item.key); err != nil {
			return err
		}
	}
	for _, chunk := range chunks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_chunks(document_id,ordinal,body) VALUES($1,$2,$3)`, documentID, chunk.Ordinal, chunk.Text); err != nil {
			return err
		}
	}
	entityKeys := make(map[string]string, len(entities))
	for i := range entities {
		entity := &entities[i]
		entity.Kind = boundedKnowledgeText(entity.Kind, 32)
		entityKey := boundedKnowledgeKey(entity.Key, 256)
		entityKeys[entity.Kind+"\x00"+entity.Key] = entityKey
		entity.Key = entityKey
		entity.Label = boundedKnowledgeText(entity.Label, 512)
	}
	for _, entity := range entities {
		data := entity.Data
		if len(data) == 0 {
			data = json.RawMessage(`{}`)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_entities(source_name,generation,kind,entity_key,label,data,document_id,hilbert_index,hyperbolic_coords)
			SELECT r.source_name,r.generation,$2,$3,$4,$5::jsonb,$6,$7,$8 FROM knowledge_sync_runs r
			WHERE r.generation=$1::uuid ON CONFLICT(source_name,generation,kind,entity_key) DO UPDATE SET
			label=EXCLUDED.label,data=EXCLUDED.data,hilbert_index=COALESCE(EXCLUDED.hilbert_index,knowledge_entities.hilbert_index),hyperbolic_coords=COALESCE(EXCLUDED.hyperbolic_coords,knowledge_entities.hyperbolic_coords)`, generation, entity.Kind, entity.Key, entity.Label, string(data), documentID, entity.HilbertIndex, entity.HyperbolicCoords); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_entity_documents(source_name,generation,kind,entity_key,document_id) SELECT source_name,generation,$2,$3,$4 FROM knowledge_sync_runs WHERE generation=$1::uuid ON CONFLICT DO NOTHING`, generation, entity.Kind, entity.Key, documentID); err != nil {
			return err
		}
	}
	for i := range links {
		link := &links[i]
		link.FromKind = boundedKnowledgeText(link.FromKind, 32)
		link.ToKind = boundedKnowledgeText(link.ToKind, 32)
		link.Relation = boundedKnowledgeText(link.Relation, 64)
		if key, ok := entityKeys[link.FromKind+"\x00"+link.FromKey]; ok {
			link.FromKey = key
		} else {
			link.FromKey = boundedKnowledgeKey(link.FromKey, 256)
		}
		if key, ok := entityKeys[link.ToKind+"\x00"+link.ToKey]; ok {
			link.ToKey = key
		} else {
			link.ToKey = boundedKnowledgeKey(link.ToKey, 256)
		}
	}
	for _, link := range links {
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_entity_links(source_name,generation,document_id,from_kind,from_key,relation,to_kind,to_key)
			SELECT source_name,generation,$2,$3,$4,$5,$6,$7 FROM knowledge_sync_runs WHERE generation=$1::uuid
			ON CONFLICT DO NOTHING`, generation, documentID, link.FromKind, link.FromKey, link.Relation, link.ToKind, link.ToKey); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE knowledge_sync_runs SET documents=documents+1,chunks=chunks+$2 WHERE generation=$1::uuid AND state='running'`, generation, len(chunks))
	if err != nil {
		return err
	}
	return tx.Commit()
}

// boundedKnowledgeKey keeps oversized identifiers unique and stable while
// preserving a readable prefix. The full upstream value remains in document data.
func boundedKnowledgeKey(value string, maxRunes int) string {
	value = strings.ToValidUTF8(value, "�")
	if utf8.RuneCountInString(value) <= maxRunes {
		return value
	}
	digest := sha256.Sum256([]byte(value))
	suffix := fmt.Sprintf("~%x", digest[:12])
	prefixRunes := maxRunes - utf8.RuneCountInString(suffix)
	if prefixRunes < 1 {
		return suffix[1:]
	}
	runes := []rune(value)
	return string(runes[:prefixRunes]) + suffix
}

func boundedKnowledgeText(value string, maxRunes int) string {
	value = strings.ToValidUTF8(value, "�")
	runes := []rune(value)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return value
}

func (s *KnowledgeStore) PutEnrichment(ctx context.Context, generation, sourceName string, item KnowledgeEnrichment) error {
	data := item.Data
	if len(data) == 0 {
		data = json.RawMessage(`{}`)
	}
	observed := item.ObservedAt
	if observed.IsZero() {
		observed = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO knowledge_entity_enrichments(source_name,generation,entity_kind,entity_key,enrichment_kind,data,observed_at)
		SELECT r.source_name,r.generation,$3,$4,$5,$6::jsonb,$7 FROM knowledge_sync_runs r
		WHERE r.source_name=$1 AND r.generation=$2::uuid AND r.state='running'
		ON CONFLICT(source_name,generation,entity_kind,entity_key,enrichment_kind) DO UPDATE SET data=EXCLUDED.data,observed_at=EXCLUDED.observed_at`,
		sourceName, generation, item.Kind, item.Key, item.ValueKind, string(data), observed)
	return err
}

func (s *KnowledgeStore) PutArtifact(ctx context.Context, generation, source, externalID, kind, name, uri string, metadata json.RawMessage) error {
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO knowledge_artifacts(source_name,generation,document_id,artifact_kind,name,uri,metadata)
		SELECT d.source_name,d.generation,d.id,$4,$5,$6,$7::jsonb FROM knowledge_documents d
		WHERE d.source_name=$1 AND d.generation=$2::uuid AND d.external_id=$3
		ON CONFLICT DO NOTHING`, source, generation, externalID, kind, name, uri, string(metadata))
	return err
}

// PutEnrichments batches feed scores so a million-row source does not require a million round trips.
func (s *KnowledgeStore) PutEnrichments(ctx context.Context, generation, sourceName string, items []KnowledgeEnrichment) error {
	if len(items) == 0 {
		return nil
	}
	payload := make([]map[string]any, 0, len(items))
	for _, item := range items {
		data := item.Data
		if len(data) == 0 {
			data = json.RawMessage(`{}`)
		}
		observed := item.ObservedAt
		if observed.IsZero() {
			observed = time.Now().UTC()
		}
		payload = append(payload, map[string]any{"kind": item.Kind, "key": item.Key, "value_kind": item.ValueKind, "data": data, "observed_at": observed})
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO knowledge_entity_enrichments(source_name,generation,entity_kind,entity_key,enrichment_kind,data,observed_at)
 SELECT r.source_name,r.generation,x.kind,x.key,x.value_kind,x.data,x.observed_at FROM knowledge_sync_runs r
 CROSS JOIN LATERAL jsonb_to_recordset($3::jsonb) AS x(kind text,key text,value_kind text,data jsonb,observed_at timestamptz)
 WHERE r.source_name=$1 AND r.generation=$2::uuid AND r.state='running'
 ON CONFLICT(source_name,generation,entity_kind,entity_key,enrichment_kind) DO UPDATE SET data=EXCLUDED.data,observed_at=EXCLUDED.observed_at`, sourceName, generation, string(raw))
	return err
}

func (s *KnowledgeStore) CompleteSync(ctx context.Context, sourceName, generation, cursor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := tx.ExecContext(ctx, `UPDATE knowledge_sync_runs r SET state='complete',cursor=$3,finished_at=now(),
		documents=(SELECT count(*) FROM knowledge_documents d WHERE d.source_name=r.source_name AND d.generation=r.generation),
		chunks=(SELECT count(*) FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id
			WHERE d.source_name=r.source_name AND d.generation=r.generation)
		WHERE r.source_name=$1 AND r.generation=$2::uuid AND r.state='running'`, sourceName, generation, cursor)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("knowledge sync generation is not running")
	}
	result, err = tx.ExecContext(ctx, `UPDATE knowledge_sources SET active_generation=$2::uuid,cursor=$3 WHERE name=$1`, sourceName, generation, cursor)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown knowledge source %q", sourceName)
	}
	// Keep a small run history for diagnostics while deleting stale source data
	// from old generations. Cascades remove their documents, chunks, vectors,
	// entities, links, artifacts and asset matches together.
	if _, err = tx.ExecContext(ctx, `DELETE FROM knowledge_sync_runs
		WHERE source_name=$1 AND generation<>$2::uuid AND generation NOT IN (
			SELECT generation FROM knowledge_sync_runs WHERE source_name=$1
			ORDER BY started_at DESC LIMIT 10
		)`, sourceName, generation); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	sharedKnowledgeLRU.invalidate()
	return nil
}

func (s *KnowledgeStore) FailSync(ctx context.Context, sourceName, generation, reason string, partial bool) error {
	state := "failed"
	if partial {
		state = "partial"
	}
	if len(reason) > 2048 {
		reason = strings.ToValidUTF8(reason, "�")
		for len(reason) > 2048 {
			_, size := utf8.DecodeLastRuneInString(reason)
			reason = reason[:len(reason)-size]
		}
	}
	result, err := s.db.ExecContext(ctx, `UPDATE knowledge_sync_runs SET state=$3,error=$4,finished_at=now()
		WHERE source_name=$1 AND generation=$2::uuid AND state='running'`, sourceName, generation, state, reason)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("knowledge sync generation is not running")
	}
	return nil
}

func (s *KnowledgeStore) CurrentDocument(ctx context.Context, sourceName, externalID string) (*KnowledgeDocument, error) {
	var doc KnowledgeDocument
	err := s.db.QueryRowContext(ctx, `SELECT d.source_name,d.external_id,d.title,d.url,d.content_type,d.content,d.modified_at,d.fetched_at
		FROM knowledge_documents d JOIN knowledge_sources s ON s.name=d.source_name AND s.active_generation=d.generation
		WHERE d.source_name=$1 AND d.external_id=$2`, sourceName, externalID).Scan(
		&doc.SourceName, &doc.ExternalID, &doc.Title, &doc.URL, &doc.ContentType, &doc.Content, &doc.ModifiedAt, &doc.FetchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &doc, nil
}
