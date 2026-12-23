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
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const EmbeddingDimensions = 384

// Embedder calls an OpenAI-compatible embeddings endpoint. It is optional: the
// knowledge index and full-text search do not depend on one being configured.
type Embedder struct {
	URL, Model, APIKey string
	Client             *http.Client
	configMu           sync.RWMutex
}

func NewEmbedder(url, model, apiKey string) *Embedder {
	return &Embedder{
		URL:    strings.TrimRight(strings.TrimSpace(url), "/"),
		Model:  strings.TrimSpace(model),
		APIKey: strings.TrimSpace(apiKey),
		Client: &http.Client{Timeout: 45 * time.Second},
	}
}

func NewEmbedderFromEnv() *Embedder {
	url := strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_URL")), "/")
	model := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_MODEL"))
	if url == "" || model == "" {
		return nil
	}
	return NewEmbedder(url, model, strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_API_KEY")))
}

func (e *Embedder) Configure(url, model, apiKey string) {
	if e == nil {
		return
	}
	e.configMu.Lock()
	e.URL = strings.TrimRight(strings.TrimSpace(url), "/")
	e.Model = strings.TrimSpace(model)
	e.APIKey = strings.TrimSpace(apiKey)
	e.configMu.Unlock()
}

// Snapshot returns an immutable copy of one endpoint/model/key configuration.
// Long-running work should use one snapshot from start to finish so concurrent
// settings changes cannot relabel vectors generated under another model.
func (e *Embedder) Snapshot() *Embedder {
	if e == nil {
		return nil
	}
	urlValue, model, apiKey := e.config()
	e.configMu.RLock()
	client := e.Client
	e.configMu.RUnlock()
	return &Embedder{URL: urlValue, Model: model, APIKey: apiKey, Client: client}
}

func (e *Embedder) config() (string, string, string) {
	if e == nil {
		return "", "", ""
	}
	e.configMu.RLock()
	defer e.configMu.RUnlock()
	return e.URL, e.Model, e.APIKey
}

func (e *Embedder) ConfigValues() (string, string, string) { return e.config() }

func (e *Embedder) Configured() bool {
	url, model, _ := e.config()
	return url != "" && model != ""
}

func (e *Embedder) ModelName() string {
	_, model, _ := e.config()
	return model
}

func (e *Embedder) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	snapshot := e.Snapshot()
	return snapshot.embed(ctx, texts)
}

// EmbedWithModel returns the exact model identity captured with the request.
func (e *Embedder) EmbedWithModel(ctx context.Context, texts []string) ([][]float32, string, error) {
	snapshot := e.Snapshot()
	vectors, err := snapshot.embed(ctx, texts)
	return vectors, snapshot.ModelName(), err
}

func (e *Embedder) embed(ctx context.Context, texts []string) ([][]float32, error) {
	urlValue, model, apiKey := e.config()
	if urlValue == "" || model == "" {
		return nil, errors.New("embedding endpoint is not configured")
	}
	endpoint, err := url.Parse(urlValue)
	if err != nil {
		return nil, fmt.Errorf("invalid embedding endpoint: %w", err)
	}
	if (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("embedding endpoint must be an HTTP(S) URL without user info, query, or fragment")
	}
	if apiKey != "" && endpoint.Scheme != "https" {
		return nil, errors.New("embedding API keys require an HTTPS endpoint")
	}
	if len(texts) == 0 || len(texts) > 128 {
		return nil, errors.New("embedding batch must contain 1 to 128 texts")
	}
	body, err := json.Marshal(map[string]any{"model": model, "input": texts})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlValue+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	// Embedding input can include user queries and corpus text. Even without an
	// API key, do not forward it to a different host through a redirect.
	clientCopy := *client
	clientCopy.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 || next.URL.Scheme != endpoint.Scheme || !strings.EqualFold(next.URL.Host, endpoint.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err := clientCopy.Do(req)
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
