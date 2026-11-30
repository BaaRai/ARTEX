package rag

import (
	"errors"
	"testing"
)

type failingProvider struct{}

func (failingProvider) Embed(string) ([]float64, error) {
	return nil, errors.New("embed failed")
}

func (failingProvider) Name() string {
	return "failing"
}

func TestVectorSearch(t *testing.T) {
	index := NewVectorIndex(NewHashEmbedding(64))
	if err := index.Add(Chunk{ID: "target", Text: "alpha beta gamma"}); err != nil {
		t.Fatal(err)
	}
	if err := index.Add(Chunk{ID: "other", Text: "quantum physics relativity"}); err != nil {
		t.Fatal(err)
	}
	results, err := index.Search("alpha beta gamma", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].ID != "target" || results[1].ID != "other" {
		t.Fatalf("results = %+v", results)
	}
	if results[0].Score <= results[1].Score {
		t.Fatalf("scores = %v, %v", results[0].Score, results[1].Score)
	}
	if index.Name() != "hash-v1" {
		t.Fatalf("name = %s", index.Name())
	}
	if got, err := NewVectorIndex(nil).Search("anything", 1); err != nil || len(got) != 0 {
		t.Fatalf("empty index = %+v, %v", got, err)
	}
}

func TestVectorErrors(t *testing.T) {
	index := NewVectorIndex(failingProvider{})
	if err := index.Add(Chunk{ID: "a", Text: "alpha beta"}); err == nil {
		t.Fatal("expected Add error")
	}
	if _, err := index.Search("alpha beta", 1); err == nil {
		t.Fatal("expected Search error")
	}
}
