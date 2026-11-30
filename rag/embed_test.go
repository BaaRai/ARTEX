package rag

import (
	"math"
	"reflect"
	"testing"
)

func TestHashEmbeddingDeterminism(t *testing.T) {
	embedding := NewHashEmbedding(32)
	first, err := embedding.Embed("alpha beta gamma")
	if err != nil {
		t.Fatal(err)
	}
	second, err := embedding.Embed("alpha beta gamma")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("embedding is not deterministic")
	}
	if len(first) != 32 {
		t.Fatalf("dimensions = %d, want 32", len(first))
	}
	if norm := vectorNorm(first); math.Abs(norm-1) > 1e-9 {
		t.Fatalf("norm = %v, want 1", norm)
	}
	other, err := embedding.Embed("delta epsilon zeta")
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(first, other) {
		t.Fatal("different texts produced the same embedding")
	}
	if embedding.Name() != "hash-v1" {
		t.Fatalf("name = %s", embedding.Name())
	}
	if NewHashEmbedding(0).Dim != defaultHashDim {
		t.Fatal("invalid default dimensions")
	}
}

func TestHashEmbeddingShortTokens(t *testing.T) {
	vector, err := NewHashEmbedding(16).Embed("a I 7")
	if err != nil {
		t.Fatal(err)
	}
	if vectorNorm(vector) != 0 {
		t.Fatalf("expected zero vector, got %v", vector)
	}
}
