package rag

import (
	"fmt"
	"testing"
)

func TestBM25Ranking(t *testing.T) {
	b := NewBM25()
	b.Add(Chunk{ID: "short", Text: "alpha beta"})
	b.Add(Chunk{ID: "long", Text: "alpha beta gamma delta epsilon zeta eta theta"})
	b.Add(Chunk{ID: "other", Text: "totally unrelated content"})
	results := b.Search("alpha beta", 10)
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].ID != "short" || results[1].ID != "long" {
		t.Fatalf("ranking = %s, %s", results[0].ID, results[1].ID)
	}
	if results[0].Score <= results[1].Score {
		t.Fatalf("scores = %v, %v", results[0].Score, results[1].Score)
	}
}

func TestBM25DefaultLimitAndDeterminism(t *testing.T) {
	b := NewBM25()
	for i := 0; i < 7; i++ {
		b.Add(Chunk{ID: fmt.Sprintf("d%d", i), Text: "common vocabulary token"})
	}
	first := b.Search("common", 0)
	if len(first) != 5 {
		t.Fatalf("default limit = %d, want 5", len(first))
	}
	second := b.Search("common", 0)
	for i := range first {
		if first[i].ID != second[i].ID || first[i].Score != second[i].Score {
			t.Fatal("search is not deterministic")
		}
	}
	b2 := NewBM25()
	b2.Add(Chunk{ID: "z", Text: "identical content here"})
	b2.Add(Chunk{ID: "a", Text: "identical content here"})
	results := b2.Search("identical content", 5)
	if len(results) != 2 || results[0].ID != "a" || results[1].ID != "z" {
		t.Fatalf("tie-break results = %+v", results)
	}
}
