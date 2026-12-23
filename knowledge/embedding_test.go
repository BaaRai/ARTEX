package knowledge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbedRestoresIndexOrderFromOpenAICompatibleResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/embeddings" {
			t.Fatalf("embedding request = %s %s", r.Method, r.URL.Path)
		}
		var request struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.Model != "local-test" || len(request.Input) != 2 {
			t.Fatalf("embedding request payload = %+v", request)
		}
		left, right := make([]float32, EmbeddingDimensions), make([]float32, EmbeddingDimensions)
		left[0], right[0] = 1, 2
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{
			map[string]any{"index": 1, "embedding": right},
			map[string]any{"index": 0, "embedding": left},
		}})
	}))
	defer server.Close()
	embedder := &Embedder{URL: server.URL + "/v1", Model: "local-test", Client: server.Client()}
	vectors, err := embedder.Embed(context.Background(), []string{"first", "second"})
	if err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 2 || vectors[0][0] != 1 || vectors[1][0] != 2 {
		t.Fatalf("embedding vectors were not restored by index: %v", vectors)
	}
}

func TestEmbedRejectsMalformedVectorCountAndDimensions(t *testing.T) {
	for _, body := range []string{`{"data":[]}`, `{"data":[{"index":0,"embedding":[0.1]}]}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		embedder := &Embedder{URL: server.URL, Model: "test", Client: server.Client()}
		_, err := embedder.Embed(context.Background(), []string{"query"})
		server.Close()
		if err == nil {
			t.Fatalf("accepted malformed embedding response %s", body)
		}
	}
}

func TestEmbedRejectsAPIKeyOverHTTPBeforeSending(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	embedder := NewEmbedder(server.URL, "test", "secret")
	_, err := embedder.Embed(context.Background(), []string{"query text"})
	if err == nil || !strings.Contains(err.Error(), "require an HTTPS endpoint") {
		t.Fatalf("HTTP endpoint error = %v", err)
	}
	if called {
		t.Fatal("sent an embedding request with an API key over HTTP")
	}
}

func TestEmbedDoesNotFollowCrossOriginRedirect(t *testing.T) {
	redirected := false
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL+"/embeddings")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	embedder := NewEmbedder(origin.URL, "test", "")
	_, err := embedder.Embed(context.Background(), []string{"query text"})
	if err == nil {
		t.Fatal("expected redirect response to fail")
	}
	if redirected {
		t.Fatal("sent embedding input to a different host after redirect")
	}
}
