package rag

type HybridIndex struct {
	bm25   *BM25
	vector *VectorIndex
}

func NewHybridIndex(p EmbeddingProvider) *HybridIndex {
	return &HybridIndex{bm25: NewBM25(), vector: NewVectorIndex(p)}
}

func (h *HybridIndex) Add(c Chunk) error {
	if h == nil {
		return nil
	}
	if h.bm25 == nil {
		h.bm25 = NewBM25()
	}
	if h.vector == nil {
		h.vector = NewVectorIndex(nil)
	}
	if err := h.vector.Add(c); err != nil {
		return err
	}
	h.bm25.Add(c)
	return nil
}

func (h *HybridIndex) Search(query string, limit int) ([]Result, error) {
	if limit <= 0 {
		limit = 5
	}
	if h == nil {
		return nil, nil
	}
	if h.bm25 == nil {
		h.bm25 = NewBM25()
	}
	if h.vector == nil {
		h.vector = NewVectorIndex(nil)
	}
	candidates := h.vector.size()
	bmResults := h.bm25.Search(query, candidates)
	vecResults, err := h.vector.Search(query, candidates)
	if err != nil {
		return nil, err
	}
	bmScores := normalizedScores(bmResults)
	vecScores := normalizedScores(vecResults)
	merged := make(map[string]Result, len(bmResults)+len(vecResults))
	for _, result := range bmResults {
		merged[result.ID] = Result{Chunk: result.Chunk, Score: 0.7 * bmScores[result.ID]}
	}
	for _, result := range vecResults {
		score := 0.3 * vecScores[result.ID]
		if existing, ok := merged[result.ID]; ok {
			existing.Score += score
			merged[result.ID] = existing
			continue
		}
		merged[result.ID] = Result{Chunk: result.Chunk, Score: score}
	}
	results := make([]Result, 0, len(merged))
	for _, result := range merged {
		results = append(results, result)
	}
	sortResults(results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func (h *HybridIndex) Name() string {
	if h == nil || h.vector == nil {
		return NewHashEmbedding(0).Name()
	}
	return h.vector.Name()
}

func normalizedScores(results []Result) map[string]float64 {
	scores := make(map[string]float64, len(results))
	maxScore := 0.0
	for _, result := range results {
		if result.Score < 0 {
			continue
		}
		scores[result.ID] = result.Score
		if result.Score > maxScore {
			maxScore = result.Score
		}
	}
	if maxScore == 0 {
		return scores
	}
	for id := range scores {
		scores[id] /= maxScore
	}
	return scores
}
