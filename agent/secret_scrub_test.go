package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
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

func TestScrubTranscriptPreservesStructuralDiscriminators(t *testing.T) {
	line := `{"uuid":"u-struct","session_id":"s-struct","type":"message","usage":{"input_tokens":1234,"output_tokens":7},"message":{"role":"assistant","content":[{"type":"text","text":"the password is text"},{"type":"tool_use","id":"tool-1","name":"save_task_credential","input":{"domain":"x.test","password":"text"}}]}}`
	got, ok := scrubTranscriptLine(line, []string{"text"})
	if !ok {
		t.Fatal("discriminator fixture was not scrubbed")
	}
	var rec transcript.Record
	if err := json.Unmarshal([]byte(got), &rec); err != nil {
		t.Fatalf("scrubbed line is invalid JSON: %v", err)
	}
	if rec.Type != "message" || rec.Message == nil || rec.Message.Role != llm.RoleAssistant || rec.Usage.InputTokens != 1234 {
		t.Fatalf("record structural fields changed: %+v", rec)
	}
	blocks := rec.Message.Content
	if len(blocks) != 2 || blocks[0].Type != llm.BlockText || blocks[1].Type != llm.BlockToolUse {
		t.Fatalf("content block discriminators changed: %+v", blocks)
	}
	if blocks[1].Name != "save_task_credential" || blocks[1].ID != "tool-1" {
		t.Fatalf("tool identity changed: %+v", blocks[1])
	}
	if strings.Contains(blocks[0].Text, "password is text") {
		t.Fatalf("content secret was not scrubbed: %q", blocks[0].Text)
	}
	var input map[string]any
	if err := json.Unmarshal(blocks[1].Input, &input); err != nil {
		t.Fatalf("tool input invalid: %v", err)
	}
	if input["password"] != "[REDACTED]" || input["domain"] != "x.test" {
		t.Fatalf("tool input not redacted correctly: %s", blocks[1].Input)
	}
}

func TestRedactTranscriptToolInputScrubsOnlyJSONStringValues(t *testing.T) {
	tests := []struct {
		name   string
		secret string
		input  string
		check  func(t *testing.T, decoded map[string]any, raw string)
	}{
		{
			name:   "secret matching numeric value",
			secret: "42",
			input:  `{"count":42,"note":"value 42"}`,
			check: func(t *testing.T, decoded map[string]any, raw string) {
				if decoded["count"] != json.Number("42") {
					t.Fatalf("numeric value changed: %s", raw)
				}
				if decoded["note"] != "value [REDACTED]" {
					t.Fatalf("string secret not scrubbed: %s", raw)
				}
			},
		},
		{
			name:   "secret matching object key",
			secret: "username",
			input:  `{"username":"alice","note":"username echoed"}`,
			check: func(t *testing.T, decoded map[string]any, raw string) {
				if decoded["username"] != "alice" {
					t.Fatalf("object key or value changed: %s", raw)
				}
				if decoded["note"] != "[REDACTED] echoed" {
					t.Fatalf("string secret not scrubbed: %s", raw)
				}
				if _, ok := decoded["[REDACTED]"]; ok {
					t.Fatalf("object key was replaced: %s", raw)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := &runSecrets{
				set:  map[string]struct{}{tt.secret: {}},
				list: []string{tt.secret},
			}
			msg := llm.Message{
				Role: llm.RoleAssistant,
				Content: []llm.ContentBlock{{
					Type:  llm.BlockToolUse,
					ID:    "call-json",
					Name:  "custom_tool",
					Input: json.RawMessage(tt.input),
				}},
			}

			got := redactTranscriptMessage(msg, rs)
			raw := string(got.Content[0].Input)
			if !json.Valid(got.Content[0].Input) {
				t.Fatalf("tool input is no longer valid JSON: %s", raw)
			}
			dec := json.NewDecoder(strings.NewReader(raw))
			dec.UseNumber()
			var decoded map[string]any
			if err := dec.Decode(&decoded); err != nil {
				t.Fatalf("failed to decode tool input: %v", err)
			}
			tt.check(t, decoded, raw)
		})
	}
}

func TestScrubTranscriptWriteAndRenameFailuresAreReturned(t *testing.T) {
	dir := t.TempDir()
	store := transcript.NewStore(dir)
	sessionID := "scrub-error"
	path := store.MainPath(sessionID)
	rec := transcript.Record{UUID: "u-error", SessionID: sessionID, Type: "message", Message: &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("secret-42")}}}
	if err := store.Append(path, rec); err != nil {
		t.Fatal(err)
	}
	oldWrite, oldRename := writeSecretTranscriptFile, renameSecretTranscriptFile
	t.Cleanup(func() { writeSecretTranscriptFile, renameSecretTranscriptFile = oldWrite, oldRename })
	writeSecretTranscriptFile = func(string, []byte, os.FileMode) error { return errors.New("write failed") }
	if err := scrubTranscriptSecrets(store, sessionID, []string{"secret-42"}); err == nil || !strings.Contains(err.Error(), "write failed") {
		t.Fatalf("write failure was swallowed: %v", err)
	}
	writeSecretTranscriptFile = oldWrite
	renameSecretTranscriptFile = func(string, string) error { return errors.New("rename failed") }
	if err := scrubTranscriptSecrets(store, sessionID, []string{"secret-42"}); err == nil || !strings.Contains(err.Error(), "rename failed") {
		t.Fatalf("rename failure was swallowed: %v", err)
	}
}

func TestRedactTranscriptMessagePreservesToolResultContentAndStructure(t *testing.T) {
	rs := &runSecrets{set: map[string]struct{}{"secret-value": {}}}
	rs.list = []string{"secret-value"}
	msg := llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type:      llm.BlockToolResult,
		ToolUseID: "tool-1",
		IsError:   false,
		Content: []llm.ContentBlock{
			llm.TextBlock("public before secret-value after"),
			{Type: llm.BlockThinking, Thinking: "keep secret-value out of thinking", Signature: "sig-1"},
		},
	}}}
	got := redactTranscriptMessage(msg, rs)
	if got.Role != msg.Role {
		t.Fatalf("role changed: %+v", got)
	}
	block := got.Content[0]
	if block.Type != llm.BlockToolResult || block.ToolUseID != "tool-1" || block.IsError {
		t.Fatalf("tool result structural fields changed: %+v", block)
	}
	if len(block.Content) != 2 {
		t.Fatalf("tool result children were dropped: %+v", block.Content)
	}
	if block.Content[0].Type != llm.BlockText || !strings.Contains(block.Content[0].Text, "public before") || !strings.Contains(block.Content[0].Text, "after") {
		t.Fatalf("public tool-result text was not preserved: %+v", block.Content[0])
	}
	if strings.Contains(block.Content[0].Text, "secret-value") {
		t.Fatalf("secret leaked in tool-result text: %q", block.Content[0].Text)
	}
	if block.Content[1].Signature != "sig-1" || block.Content[1].Type != llm.BlockThinking {
		t.Fatalf("thinking structural fields changed: %+v", block.Content[1])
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
