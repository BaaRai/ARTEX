package rag

import "errors"

type vectorEntry struct {
	chunk  Chunk
	vector []float64
}

type VectorIndex struct {
	provider EmbeddingProvider
	entries  []vectorEntry
	ids      map[string]int
}

func NewVectorIndex(p EmbeddingProvider) *VectorIndex {
	if p == nil {
		p = NewHashEmbedding(0)
	}
	return &VectorIndex{provider: p, ids: make(map[string]int)}
}

func (v *VectorIndex) Add(c Chunk) error {
	if v == nil {
		return errors.New("rag: nil vector index")
	}
	if v.provider == nil {
		v.provider = NewHashEmbedding(0)
	}
	if v.ids == nil {
		v.ids = make(map[string]int)
	}
	if _, exists := v.ids[c.ID]; exists {
		return nil
	}
	vector, err := v.provider.Embed(c.Text)
	if err != nil {
		return err
	}
	v.ids[c.ID] = len(v.entries)
	v.entries = append(v.entries, vectorEntry{chunk: c, vector: vector})
	return nil
}

func (v *VectorIndex) Search(query string, limit int) ([]Result, error) {
	if limit <= 0 {
		limit = 5
	}
	if v == nil || v.provider == nil {
		return nil, errors.New("rag: nil vector index")
	}
	embedding, err := v.provider.Embed(query)
	if err != nil {
		return nil, err
	}
	queryNorm := vectorNorm(embedding)
	results := make([]Result, 0, len(v.entries))
	for _, entry := range v.entries {
		results = append(results, Result{Chunk: entry.chunk, Score: cosine(embedding, queryNorm, entry.vector)})
	}
	sortResults(results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func (v *VectorIndex) Name() string {
	if v == nil || v.provider == nil {
		return NewHashEmbedding(0).Name()
	}
	return v.provider.Name()
}

func (v *VectorIndex) size() int {
	if v == nil {
		return 0
	}
	return len(v.entries)
}

func cosine(a []float64, aNorm float64, b []float64) float64 {
	if aNorm == 0 || len(a) != len(b) {
		return 0
	}
	bNorm := vectorNorm(b)
	if bNorm == 0 {
		return 0
	}
	dot := 0.0
	for i, value := range a {
		dot += value * b[i]
	}
	return dot / (aNorm * bNorm)
}
