package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/validators"
)

// mockPageEvaluator is a pageEvaluator double for the browserClient test — captures
// the args it was called with so the test can assert the wiring (scope, url, expr).
type mockPageEvaluator struct {
	value    string
	err      error
	gotScope string
	gotURL   string
	gotExpr  string
}

func (m *mockPageEvaluator) EvalPage(ctx context.Context, scope, proxy, caCertPath, holder, url, expr string) (string, error) {
	m.gotScope, m.gotURL, m.gotExpr = scope, url, expr
	if m.err != nil {
		return "", m.err
	}
	return m.value, nil
}

// The browserClient turns a request into a browser evaluation and surfaces the
// effect as the capture body; it must pass the marker's effect expression and the
// request URL (so ValidateVictimGoto sees "did the payload execute").
func TestBrowserClientEvaluatesMarkerEffect(t *testing.T) {
	mock := &mockPageEvaluator{value: "1"}
	bc := &browserClient{eval: mock, scope: "task-7", proxy: "http://p:8080", caCert: "/ca.pem", holder: "victim/f3"}
	req, _ := http.NewRequest(http.MethodGet, "http://x.test/p?q=hello", nil)

	cap, err := bc.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if string(cap.Body) != "1" {
		t.Fatalf("capture body = %q, want the evaluated effect \"1\"", string(cap.Body))
	}
	if mock.gotScope != "task-7" {
		t.Errorf("scope = %q, want task-7", mock.gotScope)
	}
	if mock.gotURL != "http://x.test/p?q=hello" {
		t.Errorf("url = %q, want the request URL", mock.gotURL)
	}
	if mock.gotExpr != validators.VictimEffectExpr {
		t.Errorf("expr = %q, want %q (the marker's effect variable)", mock.gotExpr, validators.VictimEffectExpr)
	}
}

// A browser error surfaces as a client error (the validator turns it into
// inconclusive — never a crash).
func TestBrowserClientPropagatesError(t *testing.T) {
	mock := &mockPageEvaluator{err: context.DeadlineExceeded}
	bc := &browserClient{eval: mock, scope: "task-7"}
	req, _ := http.NewRequest(http.MethodGet, "http://x.test/p", nil)
	if _, err := bc.Do(context.Background(), req); err == nil {
		t.Fatal("expected the browser error to surface")
	}
}