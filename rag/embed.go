package rag

import (
	"hash/fnv"
	"math"
)

const defaultHashDim = 256

type EmbeddingProvider interface {
	Embed(string) ([]float64, error)
	Name() string
}

type HashEmbedding struct {
	Dim int
}

func NewHashEmbedding(dim int) *HashEmbedding {
	if dim <= 0 {
		dim = defaultHashDim
	}
	return &HashEmbedding{Dim: dim}
}

func (h *HashEmbedding) Embed(s string) ([]float64, error) {
	dim := defaultHashDim
	if h != nil && h.Dim > 0 {
		dim = h.Dim
	}
	vector := make([]float64, dim)
	for _, token := range Tokenize(s) {
		hash := fnv.New64a()
		_, _ = hash.Write([]byte(token))
		value := hash.Sum64()
		sign := 1.0
		if value&(1<<63) != 0 {
			sign = -1
		}
		vector[int(value%uint64(dim))] += sign
	}
	norm := vectorNorm(vector)
	if norm > 0 {
		for i := range vector {
			vector[i] /= norm
		}
	}
	return vector, nil
}

func (h *HashEmbedding) Name() string {
	return "hash-v1"
}

func vectorNorm(vector []float64) float64 {
	sum := 0.0
	for _, value := range vector {
		sum += value * value
	}
	return math.Sqrt(sum)
}
