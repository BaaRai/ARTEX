package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/jepa"
)

func TestJepaAdviceCoversStructuredHTTPTools(t *testing.T) {
	svc := &fakeWorldModel{score: jepa.Score{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.96}}
	l := testJepaLink(t, svc)
	l.remember(7, "app.example.test:443", 42)
	l.remember(7, "outside.example.test:443", 0)
	ctx := context.Background()

	rawHTTP := `{"method":"GET","url":"https://app.example.test/api/raw"}`
	msg, hold := l.advise(ctx, 7, "RawHTTP", []byte(rawHTTP))
	if !hold || !strings.Contains(msg, jepa.CodePredictedNoop) {
		t.Fatalf("RawHTTP advise hold=%v msg=%q", hold, msg)
	}
	raceHTTP := `{"requests":[{"method":"GET","url":"https://app.example.test/admin"},{"method":"POST","url":"https://app.example.test/login","body":"u=x"}]}`
	msg, hold = l.advise(ctx, 7, "RaceHTTP", []byte(raceHTTP))
	if !hold || !strings.Contains(msg, jepa.CodePredictedNoop) {
		t.Fatalf("RaceHTTP advise hold=%v msg=%q", hold, msg)
	}
	singleRace := `{"single":{"method":"POST","url":"https://app.example.test/login","headers":[{"name":"Cookie","value":"s=1"}]},"count":4}`
	if msg, hold := l.advise(ctx, 7, "RaceHTTP", []byte(singleRace)); !hold || !strings.Contains(msg, jepa.CodePredictedNoop) {
		t.Fatalf("RaceHTTP single advise hold=%v msg=%q", hold, msg)
	}
	rawWire := `{"url":"https://app.example.test/ignored","raw_wire":"POST /raw/path?x=1 HTTP/1.1\r\nHost: app.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=1"}`
	call, ok := l.httpToolCall(7, jepaHTTPInput{
		URL:     "https://app.example.test/ignored",
		RawWire: "POST /raw/path?x=1 HTTP/1.1\r\nHost: app.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=1",
	})
	if !ok || call.Template != "/raw/path" || call.Request.Method != "POST" || string(call.Request.Body) != "x=1" {
		t.Fatalf("raw_wire call = ok=%v %+v", ok, call)
	}
	_ = rawWire

	// Bash is still never parsed or held, and unknown hosts make no call.
	hits := svc.hits.Load()
	for name, c := range map[string]struct {
		task        int64
		tool, input string
	}{
		"Bash":                     {7, "Bash", `{"command":"curl https://app.example.test/api/raw"}`},
		"unknown host RawHTTP":     {7, "RawHTTP", `{"method":"GET","url":"https://unknown.example.test/api"}`},
		"unknown asset RaceHTTP":   {7, "RaceHTTP", `{"requests":[{"url":"https://outside.example.test/a"},{"url":"https://outside.example.test/b"}]}`},
		"malformed RawHTTP":        {7, "RawHTTP", `not json`},
		"RawHTTP without url":      {7, "RawHTTP", `{"raw_wire":"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n"}`},
		"RaceHTTP without request": {7, "RaceHTTP", `{}`},
	} {
		if msg, hold := l.advise(ctx, c.task, c.tool, []byte(c.input)); hold || msg != "" {
			t.Errorf("%s was held: %q", name, msg)
		}
	}
	if svc.hits.Load() != hits {
		t.Fatalf("non-HTTP/invalid calls reached the world model: %d -> %d", hits, svc.hits.Load())
	}

	// The same structured tool path is routed through the worker guard.
	m := &Manager{jepa: l}
	g := guard.New()
	block, guardMsg, _ := g.Hooks().PreToolUse(m.withJepaAdvisor(ctx, "7"), "RaceHTTP", []byte(`{"requests":[{"method":"GET","url":"https://app.example.test/state"},{"method":"POST","url":"https://app.example.test/state"}]}`))
	if !block || !strings.HasPrefix(guardMsg, "[ARTEX platform advisory, not target defense] ") {
		t.Fatalf("RaceHTTP through guard: block=%v msg=%q", block, guardMsg)
	}
}
