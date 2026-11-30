package rag

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

type SidecarEmbedding struct {
	URL    string
	Model  string
	Dim    int
	Client *http.Client
}

func NewSidecarEmbedding(url, model string, dim int) *SidecarEmbedding {
	return &SidecarEmbedding{
		URL:    strings.TrimSpace(url),
		Model:  strings.TrimSpace(model),
		Dim:    dim,
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (s *SidecarEmbedding) Name() string {
	if s == nil {
		return "sidecar-v1"
	}
	if s.Model == "" {
		return "sidecar-v1"
	}
	return "sidecar-v1:" + s.Model
}

func (s *SidecarEmbedding) Embed(text string) ([]float64, error) {
	if s == nil {
		return nil, fmt.Errorf("rag: nil sidecar embedding provider")
	}
	if s.URL == "" {
		return nil, fmt.Errorf("rag: sidecar embedding URL is empty")
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	payload, err := json.Marshal(map[string]string{"text": text, "model": s.Model})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, s.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rag: sidecar embedding status %d", resp.StatusCode)
	}
	var out struct {
		Embedding []float64 `json:"embedding"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return fitEmbedding(out.Embedding, s.Dim), nil
}

func fitEmbedding(values []float64, dim int) []float64 {
	if dim > 0 && len(values) > dim {
		values = values[:dim]
	}
	sum := 0.0
	for _, v := range values {
		sum += v * v
	}
	if sum == 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return values
	}
	norm := math.Sqrt(sum)
	for i := range values {
		values[i] /= norm
	}
	return values
}

func sidecarURLFromEnv() string {
	return strings.TrimSpace(os.Getenv("ARTEX_RAG_EMBED_URL"))
}
