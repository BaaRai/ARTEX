package rag

import (
	"fmt"
	"testing"
)

func TestHybridSearch(t *testing.T) {
	index := NewHybridIndex(NewHashEmbedding(128))
	for _, chunk := range []Chunk{
		{ID: "lexical", Text: "alpha beta gamma delta epsilon"},
		{ID: "semantic", Text: "alpha beta"},
		{ID: "noise", Text: "unrelated taxonomy content"},
	} {
		if err := index.Add(chunk); err != nil {
			t.Fatal(err)
		}
	}
	results, err := index.Search("alpha beta", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].ID != "semantic" {
		t.Fatalf("top result = %s", results[0].ID)
	}
	if results[2].ID != "noise" {
		t.Fatalf("last result = %s", results[2].ID)
	}
	if index.Name() != "hash-v1" {
		t.Fatalf("name = %s", index.Name())
	}
}

func TestHybridDefaultLimitAndTieBreak(t *testing.T) {
	index := NewHybridIndex(NewHashEmbedding(64))
	for i := 0; i < 7; i++ {
		if err := index.Add(Chunk{ID: fmt.Sprintf("d%d", i), Text: "common vocabulary token"}); err != nil {
			t.Fatal(err)
		}
	}
	results, err := index.Search("common vocabulary", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 5 {
		t.Fatalf("default limit = %d, want 5", len(results))
	}

	tied := NewHybridIndex(NewHashEmbedding(64))
	if err := tied.Add(Chunk{ID: "z", Text: "identical content here"}); err != nil {
		t.Fatal(err)
	}
	if err := tied.Add(Chunk{ID: "a", Text: "identical content here"}); err != nil {
		t.Fatal(err)
	}
	results, err = tied.Search("identical content", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].ID != "a" || results[1].ID != "z" {
		t.Fatalf("tie-break results = %+v", results)
	}
	again, err := tied.Search("identical content", 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := range results {
		if results[i].ID != again[i].ID || results[i].Score != again[i].Score {
			t.Fatal("hybrid search is not deterministic")
		}
	}
}

func TestHybridAddError(t *testing.T) {
	if err := NewHybridIndex(failingProvider{}).Add(Chunk{ID: "a", Text: "alpha beta"}); err == nil {
		t.Fatal("expected Add error")
	}
}
