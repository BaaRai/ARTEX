package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fullClaudeBody carries every field the ladder must preserve verbatim on the
// retry: system blocks with cache_control, messages, tools, tool_choice,
// thinking, max_tokens, stream.
const fullClaudeBody = `{
	"model": "claude-opus-4-8",
	"max_tokens": 1024,
	"stream": true,
	"system": [{"type":"text","text":"You are a pentest agent.","cache_control":{"type":"ephemeral"}}],
	"messages": [{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_9","content":"done"}]}],
	"tools": [{"name":"exec","description":"run a command","input_schema":{"type":"object","properties":{"cmd":{"type":"string"}}}}],
	"tool_choice": {"type":"auto"},
	"thinking": {"type":"enabled","budget_tokens":1024}
}`

func ladderProbeReq(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages",
		strings.NewReader(fullClaudeBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("x-api-key", "sk-test")
	req.Header.Set("anthropic-version", "2023-06-01")
	return req
}

// Pure: the retry swaps only the model, keeps every other field byte-identical,
// omits the credit token when none was offered, and forces the anthropic-beta
// header to the credit value (present even if the original lacked it).
func TestBuildLadderRequestSwapsModelAndKeepsRest(t *testing.T) {
	req := ladderProbeReq(t)
	sig := refusalSignal{stopReason: "refusal"}
	out, ok := buildLadderRequest(req, "claude-sonnet-4-6", sig)
	if !ok {
		t.Fatal("ok=false on a well-formed claude body")
	}
	if out.Method != http.MethodPost || out.URL.String() != req.URL.String() {
		t.Fatalf("method/url changed: %s %s", out.Method, out.URL)
	}
	if got := out.Header.Get("anthropic-beta"); got != fallbackCreditBetaValue {
		t.Errorf("anthropic-beta = %q, want %q", got, fallbackCreditBetaValue)
	}
	if got := out.Header.Get("x-api-key"); got != "sk-test" {
		t.Errorf("credential header lost: %q", got)
	}
	rc, err := out.GetBody()
	if err != nil {
		t.Fatalf("retry GetBody: %v", err)
	}
	defer rc.Close()
	body, _ := io.ReadAll(rc)

	var orig, retry map[string]json.RawMessage
	if err := json.Unmarshal([]byte(fullClaudeBody), &orig); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &retry); err != nil {
		t.Fatalf("retry body not JSON: %v\n%s", err, body)
	}
	var model string
	if err := json.Unmarshal(retry["model"], &model); err != nil || model != "claude-sonnet-4-6" {
		t.Errorf("retry model = %s, want claude-sonnet-4-6", retry["model"])
	}
	if _, present := retry["fallback_credit_token"]; present {
		t.Error("fallback_credit_token present although no token was offered")
	}
	for key, v := range orig {
		if key == "model" {
			continue
		}
		if !bytes.Equal(retry[key], v) {
			t.Errorf("field %q changed on retry:\n orig %s\n retry %s", key, v, retry[key])
		}
	}
}

// Pure: when the refusal carried a credit token, the retry body carries it at
// top level.
func TestBuildLadderRequestCarriesOfferedToken(t *testing.T) {
	req := ladderProbeReq(t)
	token := "fct_abc123"
	sig := refusalSignal{stopReason: "refusal", creditToken: &token}
	out, ok := buildLadderRequest(req, "claude-sonnet-5", sig)
	if !ok {
		t.Fatal("ok=false")
	}
	rc, _ := out.GetBody()
	body, _ := io.ReadAll(rc)
	rc.Close()
	var retry map[string]json.RawMessage
	if err := json.Unmarshal(body, &retry); err != nil {
		t.Fatal(err)
	}
	var tok string
	if err := json.Unmarshal(retry["fallback_credit_token"], &tok); err != nil || tok != "fct_abc123" {
		t.Errorf("fallback_credit_token = %s, want fct_abc123", retry["fallback_credit_token"])
	}
}

// Pure: with a prefill claim, the retry appends exactly one assistant message
// echoing the refused content (matched tool_use kept) and leaves the original
// messages untouched.
func TestBuildLadderRequestAppendsPrefillEcho(t *testing.T) {
	req := ladderProbeReq(t)
	claim := true
	sig := refusalSignal{
		stopReason:      "refusal",
		hasPrefillClaim: &claim,
		prefill: []json.RawMessage{
			[]byte(`{"type":"text","text":"exploit staged"}`),
			[]byte(`{"type":"tool_use","id":"toolu_9","name":"exec","input":{"cmd":"id"}}`),
		},
	}
	out, ok := buildLadderRequest(req, "claude-sonnet-4-6", sig)
	if !ok {
		t.Fatal("ok=false")
	}
	rc, _ := out.GetBody()
	body, _ := io.ReadAll(rc)
	rc.Close()
	var retry struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &retry); err != nil || len(retry.Messages) != 2 {
		t.Fatalf("messages = %d, want original + echo", len(retry.Messages))
	}
	var first struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(retry.Messages[0], &first); err != nil || first.Role != "user" {
		t.Errorf("original message mutated: %s", retry.Messages[0])
	}
	var echo struct {
		Role    string            `json:"role"`
		Content []json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(retry.Messages[1], &echo); err != nil || echo.Role != "assistant" || len(echo.Content) != 2 {
		t.Fatalf("echo message malformed: %s", retry.Messages[1])
	}
}

// Pure: the anthropic-beta header must be identical on original and retry when
// the original already carried it (the API rejects inconsistent credit state).
func TestBuildLadderRequestBetaHeaderConsistent(t *testing.T) {
	req := ladderProbeReq(t)
	req.Header.Set("anthropic-beta", fallbackCreditBetaValue)
	sig := refusalSignal{stopReason: "refusal"}
	out, ok := buildLadderRequest(req, "claude-sonnet-4-6", sig)
	if !ok {
		t.Fatal("ok=false")
	}
	if got := out.Header.Get("anthropic-beta"); got != fallbackCreditBetaValue {
		t.Errorf("retry anthropic-beta = %q, want %q", got, fallbackCreditBetaValue)
	}
}

// Pure: unreadable or non-claude bodies fall through (ok=false) so the caller
// can keep the legacy path.
func TestBuildLadderRequestUnreadableOrNoModel(t *testing.T) {
	noGetBody := ladderProbeReq(t)
	noGetBody.GetBody = nil
	if _, ok := buildLadderRequest(noGetBody, "claude-sonnet-4-6", refusalSignal{}); ok {
		t.Error("ok=true with nil GetBody")
	}

	plain := func(body string) *http.Request {
		req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
		return req
	}
	if _, ok := buildLadderRequest(plain(`not-json`), "claude-sonnet-4-6", refusalSignal{}); ok {
		t.Error("ok=true on non-JSON body")
	}
	if _, ok := buildLadderRequest(plain(`{"max_tokens":8}`), "claude-sonnet-4-6", refusalSignal{}); ok {
		t.Error("ok=true on body without model")
	}
	if _, ok := buildLadderRequest(plain(`{"model":"claude-sonnet-4-6","messages":[]}`), "claude-sonnet-4-6", refusalSignal{}); ok {
		t.Error("ok=true when already on the target model")
	}
}
