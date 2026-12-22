package knowledge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

const EmbeddingDimensions = 384

// Embedder calls an OpenAI-compatible embeddings endpoint. It is optional: the
// knowledge index and full-text search do not depend on one being configured.
type Embedder struct {
	URL, Model, APIKey string
	Client             *http.Client
}

func NewEmbedderFromEnv() *Embedder {
	url := strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_URL")), "/")
	model := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_MODEL"))
	if url == "" || model == "" {
		return nil
	}
	return &Embedder{URL: url, Model: model, APIKey: strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_API_KEY")), Client: &http.Client{Timeout: 45 * time.Second}}
}

func (e *Embedder) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if e == nil || e.URL == "" || e.Model == "" {
		return nil, errors.New("embedding endpoint is not configured")
	}
	if len(texts) == 0 || len(texts) > 128 {
		return nil, errors.New("embedding batch must contain 1 to 128 texts")
	}
	body, err := json.Marshal(map[string]any{"model": e.Model, "input": texts})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.APIKey)
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("embedding endpoint returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	if len(payload.Data) != len(texts) {
		return nil, errors.New("embedding endpoint returned the wrong number of vectors")
	}
	out := make([][]float32, len(texts))
	for _, row := range payload.Data {
		if row.Index < 0 || row.Index >= len(out) || len(row.Embedding) != EmbeddingDimensions {
			return nil, fmt.Errorf("embedding vector must have %d dimensions", EmbeddingDimensions)
		}
		for _, v := range row.Embedding {
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				return nil, errors.New("embedding vector contains non-finite values")
			}
		}
		out[row.Index] = row.Embedding
	}
	for _, v := range out {
		if v == nil {
			return nil, errors.New("embedding endpoint returned unordered or missing vectors")
		}
	}
	return out, nil
}
