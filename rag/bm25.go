package rag

import (
	"math"
	"sort"
)

const (
	bm25K1 = 1.5
	bm25B  = 0.75
)

type bm25Doc struct {
	chunk  Chunk
	length int
}

type BM25 struct {
	docs     map[string]bm25Doc
	order    []string
	tf       map[string]map[string]int
	df       map[string]int
	totalLen int
}

func NewBM25() *BM25 {
	b := &BM25{}
	b.ensure()
	return b
}

func (b *BM25) ensure() {
	if b.docs == nil {
		b.docs = make(map[string]bm25Doc)
	}
	if b.tf == nil {
		b.tf = make(map[string]map[string]int)
	}
	if b.df == nil {
		b.df = make(map[string]int)
	}
}

func (b *BM25) Add(c Chunk) {
	if b == nil {
		return
	}
	b.ensure()
	if _, exists := b.docs[c.ID]; exists {
		return
	}
	tokens := Tokenize(c.Text)
	freqs := make(map[string]int)
	for _, token := range tokens {
		freqs[token]++
	}
	b.docs[c.ID] = bm25Doc{chunk: c, length: len(tokens)}
	b.order = append(b.order, c.ID)
	b.totalLen += len(tokens)
	for token, count := range freqs {
		if b.tf[token] == nil {
			b.tf[token] = make(map[string]int)
		}
		b.tf[token][c.ID] = count
		b.df[token]++
	}
}

func (b *BM25) Search(query string, limit int) []Result {
	if limit <= 0 {
		limit = 5
	}
	if b == nil || len(b.docs) == 0 {
		return nil
	}
	terms := make([]string, 0, 4)
	seen := make(map[string]bool)
	for _, term := range Tokenize(query) {
		if !seen[term] {
			seen[term] = true
			terms = append(terms, term)
		}
	}
	if len(terms) == 0 {
		return nil
	}
	count := float64(len(b.docs))
	avgLen := float64(b.totalLen) / count
	if avgLen <= 0 {
		avgLen = 1
	}
	results := make([]Result, 0, len(b.docs))
	for _, id := range b.order {
		doc := b.docs[id]
		score := 0.0
		for _, term := range terms {
			freq := b.tf[term][id]
			if freq == 0 {
				continue
			}
			idf := math.Log(1 + (count-float64(b.df[term])+0.5)/(float64(b.df[term])+0.5))
			length := float64(doc.length)
			denominator := float64(freq) + bm25K1*(1-bm25B+bm25B*length/avgLen)
			score += idf * float64(freq) * (bm25K1 + 1) / denominator
		}
		if score > 0 {
			results = append(results, Result{Chunk: doc.chunk, Score: score})
		}
	}
	sortResults(results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results
}

func (b *BM25) size() int {
	if b == nil {
		return 0
	}
	return len(b.docs)
}

func sortResults(results []Result) {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Score == results[j].Score {
			return results[i].ID < results[j].ID
		}
		return results[i].Score > results[j].Score
	})
}
