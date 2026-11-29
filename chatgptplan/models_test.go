package chatgptplan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("invalid request")
		}
		w.Write([]byte(`{"models":[{"slug":"z","display_name":"Z","visibility":"list"},{"slug":"hidden","display_name":"Hidden","visibility":"hide"},{"slug":"a","display_name":"A","visibility":"list"}]}`))
	}))
	defer srv.Close()
	got, err := (Client{HTTPClient: srv.Client(), ModelsEndpoint: srv.URL}).ListModels(context.Background(), "test-token")
	if err != nil || len(got) != 2 || got[0].Slug != "z" || got[1].DisplayName != "A" {
		t.Fatalf("catalog %v %v", got, err)
	}
}
func TestListModelsErrors(t *testing.T) {
	targetReached := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetReached = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer srv.Close()
	c := Client{HTTPClient: srv.Client(), ModelsEndpoint: srv.URL}
	_, err := c.ListModels(context.Background(), "token")
	var se *StreamError
	if !errors.As(err, &se) || se.HTTPStatus != 307 || targetReached {
		t.Fatalf("redirect %v %v", err, targetReached)
	}
	_, err = c.ListModels(context.Background(), "")
	if !errors.As(err, &se) || se.Kind != "empty_token" {
		t.Fatal(err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"models":[{"visibility":"list"}]}`)) }))
	defer bad.Close()
	c.ModelsEndpoint = bad.URL
	_, err = c.ListModels(context.Background(), "token")
	if !errors.As(err, &se) || se.Kind != "invalid_catalog" {
		t.Fatal(err)
	}
}
