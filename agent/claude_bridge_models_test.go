package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const modelsAPITestToken = "sk-ant-oat01-MODELS-API-TESTONLY"

func fakeModelsAPI(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	prev := claudeModelsAPIBase
	claudeModelsAPIBase = srv.URL
	t.Cleanup(func() { claudeModelsAPIBase = prev })
}

func TestListClaudeAPIModels(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	var mu sync.Mutex
	var queries []string
	fakeModelsAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+modelsAPITestToken ||
			r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("anthropic-beta") != "oauth-2025-04-20" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		switch r.URL.Query().Get("after_id") {
		case "":
			fmt.Fprintf(w, `{"data":[{"type":"model","id":"model-a","display_name":"Model A","retires_at":null},{"type":"model","id":"model-old","display_name":"Old","retires_at":%q},{"type":"model","id":"model-b","display_name":"Model B","retires_at":%q}],"has_more":true,"last_id":"model-b"}`, past, future)
		case "model-b":
			_, _ = w.Write([]byte(`{"data":[{"type":"model","id":"model-c","display_name":"Model C"}],"has_more":false,"last_id":"model-c"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	got, err := ListClaudeAPIModels(t.Context(), http.DefaultClient, " "+modelsAPITestToken+" ")
	if err != nil {
		t.Fatal(err)
	}
	want := []ClaudeModel{{Value: "model-a", DisplayName: "Model A"}, {Value: "model-b", DisplayName: "Model B"}, {Value: "model-c", DisplayName: "Model C"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if len(queries) != 2 || queries[0] != "limit=1000" || queries[1] != "after_id=model-b&limit=1000" {
		t.Fatalf("queries %v", queries)
	}
}

func TestListClaudeAPIModelsFailure(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"json":   func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`not json`)) },
		"second page": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("after_id") == "" {
				_, _ = w.Write([]byte(`{"data":[{"id":"model-a"}],"has_more":true,"last_id":"model-a"}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fakeModelsAPI(t, h)
			got, err := ListClaudeAPIModels(t.Context(), http.DefaultClient, modelsAPITestToken)
			if err == nil || got != nil {
				t.Fatalf("got %v, %v", got, err)
			}
			if strings.Contains(err.Error(), "TESTONLY") {
				t.Fatal("the error carries the token")
			}
		})
	}
	t.Run("rejected token", func(t *testing.T) {
		fakeModelsAPI(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
		if _, err := ListClaudeAPIModels(t.Context(), http.DefaultClient, modelsAPITestToken); !IsClaudeAuthError(err) || strings.Contains(err.Error(), "TESTONLY") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("no token", func(t *testing.T) {
		t.Setenv(claudeOAuthTokenEnv, "")
		called := false
		fakeModelsAPI(t, func(http.ResponseWriter, *http.Request) { called = true })
		if _, err := ListClaudeAPIModels(t.Context(), http.DefaultClient, ""); !IsClaudeAuthError(err) || called {
			t.Fatalf("err %v called %v", err, called)
		}
	})
}
