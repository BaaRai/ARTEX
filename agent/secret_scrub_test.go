package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestScrubTranscriptPreservesJSONStructureAndRoundTrips(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	sessionID := "scrub-roundtrip"
	path := store.MainPath(sessionID)
	// A numeric secret that also appears as a JSON counter and a secret that
	// matches a key fragment must not corrupt the serialized JSONL record.
	const numericSecret = "1234"
	const keyLikeSecret = "input_tokens"
	rec := transcript.Record{
		UUID:      "u-1",
		SessionID: sessionID,
		Type:      "message",
		Timestamp: "2026-12-27T00:00:00Z",
		Usage:     &llm.Usage{InputTokens: 1234, OutputTokens: 7},
		Message: &llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				{
					Type:  llm.BlockToolUse,
					ID:    "call-1",
					Name:  "save_task_credential",
					Input: json.RawMessage(`{"domain":"x.test","username":"alice","password":"1234"}`),
				},
				{
					Type: llm.BlockText,
					Text: "stored password 1234 for input_tokens user",
				},
			},
		},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(path, rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), numericSecret) || !strings.Contains(string(raw), keyLikeSecret) {
		t.Fatalf("test fixture does not contain secrets: %s", raw)
	}

	scrubTranscriptSecrets(store, sessionID, []string{numericSecret, keyLikeSecret})

	recs, err := store.Load(path)
	if err != nil {
		t.Fatalf("Norma transcript no longer parses after scrub: %v", err)
	}
	if len(recs) != 1 || recs[0].Message == nil || recs[0].Usage == nil {
		t.Fatalf("unexpected records after scrub: %+v", recs)
	}
	if recs[0].Usage.InputTokens != 1234 || recs[0].Usage.OutputTokens != 7 {
		t.Fatalf("numeric counters changed: %+v", recs[0].Usage)
	}
	content := recs[0].Message.Content
	if len(content) != 2 || content[0].Type != llm.BlockToolUse || content[1].Type != llm.BlockText {
		t.Fatalf("content blocks changed: %+v", content)
	}
	// The JSON keys must survive even though one secret matches a key name.
	var input map[string]string
	if err := json.Unmarshal(content[0].Input, &input); err != nil {
		t.Fatalf("tool input is no longer valid JSON: %v (%s)", err, content[0].Input)
	}
	if input["password"] == numericSecret || input["password"] == "" {
		t.Fatalf("tool input password was not redacted: %s", content[0].Input)
	}
	if input["domain"] != "x.test" || input["username"] != "alice" {
		t.Fatalf("non-secret fields changed: %s", content[0].Input)
	}
	if strings.Contains(content[1].Text, numericSecret) || strings.Contains(content[1].Text, keyLikeSecret) {
		t.Fatalf("text value still carries a secret: %q", content[1].Text)
	}
	// Object keys stay intact.
	if !strings.Contains(string(raw), `"input_tokens":1234`) {
		t.Fatalf("fixture key/counter shape changed: %s", raw)
	}
}

func TestScrubTranscriptLeavesNonJSONLineUntouched(t *testing.T) {
	line := `{not valid json password=1234}`
	if got, ok := scrubTranscriptLine(line, []string{"1234"}); ok || got != line {
		t.Fatalf("malformed line rewritten: ok=%v got=%q", ok, got)
	}
}

func TestScrubTranscriptMasksDecodedSensitiveKeysRoundTrip(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	sessionID := "scrub-sensitive-key"
	path := store.MainPath(sessionID)
	const directSecret = "nested-unregistered-secret"
	const escapedSecret = "escaped-key-secret"
	rec := transcript.Record{
		UUID:      "u-sensitive",
		SessionID: sessionID,
		Type:      "message",
		Timestamp: "2026-12-27T00:00:00Z",
		Usage:     &llm.Usage{InputTokens: 42, OutputTokens: 3},
		Message: &llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "call-sensitive",
				Name:  "save_task_credential",
				Input: json.RawMessage(`{"domain":"x.test","username":"alice","password":"` + directSecret + `","meta":{"pass\u0077ord":"` + escapedSecret + `"}}`),
			}},
		},
	}
	if err := store.Append(path, rec); err != nil {
		t.Fatal(err)
	}
	// Neither secret was registered in the run scrubber: redaction must come
	// from the decoded sensitive field names themselves.
	scrubTranscriptSecrets(store, sessionID, nil)

	recs, err := store.Load(path)
	if err != nil {
		t.Fatalf("Norma transcript no longer parses after scrub: %v", err)
	}
	if len(recs) != 1 || recs[0].Message == nil || recs[0].Usage == nil {
		t.Fatalf("unexpected records after scrub: %+v", recs)
	}
	if recs[0].Usage.InputTokens != 42 || recs[0].Usage.OutputTokens != 3 {
		t.Fatalf("numeric counters changed: %+v", recs[0].Usage)
	}
	if len(recs[0].Message.Content) != 1 {
		t.Fatalf("content blocks changed: %+v", recs[0].Message.Content)
	}
	raw := string(recs[0].Message.Content[0].Input)
	if strings.Contains(raw, directSecret) || strings.Contains(raw, escapedSecret) {
		t.Fatalf("decoded sensitive field leaked in transcript input: %s", raw)
	}
	var input struct {
		Domain   string `json:"domain"`
		Username string `json:"username"`
		Password string `json:"password"`
		Meta     struct {
			Password string `json:"password"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(recs[0].Message.Content[0].Input, &input); err != nil {
		t.Fatalf("tool input is no longer valid JSON: %v (%s)", err, raw)
	}
	if input.Password != "[REDACTED]" || input.Meta.Password != "[REDACTED]" {
		t.Fatalf("sensitive fields not masked: %s", raw)
	}
	if input.Domain != "x.test" || input.Username != "alice" {
		t.Fatalf("non-secret fields changed: %s", raw)
	}
}

func TestWithTaskCredentialSecretsLoaderPreservesParentLoader(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := withTaskCredentialSecretsLoader(cancelled, func(c context.Context) []string {
		if c.Err() == nil {
			t.Error("credential loader did not receive the turn context")
		}
		return []string{"parent-secret"}
	})
	ctx = withTaskCredentialSecretsLoader(ctx, func(context.Context) []string { return []string{"local-secret"} })
	ctx, secrets := withRunSecrets(ctx)
	_ = secrets
	ctx = withTaskCredentialSecretsFor(ctx)
	r := runSecretsFrom(ctx)
	if r == nil {
		t.Fatal("missing run secrets")
	}
	all := r.all()
	for _, want := range []string{"parent-secret", "local-secret"} {
		found := false
		for _, got := range all {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("loader secrets %v missing %q", all, want)
		}
	}
}
