package rag

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSidecarEmbedding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"embedding":[3,4]}`))
	}))
	defer server.Close()

	provider := NewSidecarEmbedding(server.URL, "test", 0)
	vector, err := provider.Embed("hello")
	if err != nil {
		t.Fatal(err)
	}
	if len(vector) != 2 {
		t.Fatalf("len = %d, want 2", len(vector))
	}
	if vector[0] < 0.59 || vector[0] > 0.61 || vector[1] < 0.79 || vector[1] > 0.81 {
		t.Fatalf("vector = %v, want normalized [0.6 0.8]", vector)
	}
	if provider.Name() != "sidecar-v1:test" {
		t.Fatalf("name = %q", provider.Name())
	}
}
