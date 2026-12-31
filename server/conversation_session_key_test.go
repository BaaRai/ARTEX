package server

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type captureMessagesProvider struct {
	mu   sync.Mutex
	ids  []string
	reqs []llm.CompletionRequest
}

func (p *captureMessagesProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.ids = append(p.ids, transcript.SessionIDFrom(ctx))
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hello there"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (p *captureMessagesProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *captureMessagesProvider) snapshot() ([]string, []llm.CompletionRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.ids...), append([]llm.CompletionRequest(nil), p.reqs...)
}

func TestConversationTranscriptIsolationFromStaleNumericFile(t *testing.T) {
	t.Parallel()

	const staleMarker = "PRIOR_HISTORY_MARKER_98765"
	dataDir := t.TempDir()
	store := transcript.NewStore(filepath.Join(dataDir, "transcripts"))

	// Pre-seed a leftover transcript file from a prior database lifetime at conv-1.jsonl.
	w := store.NewWriter("conv-1", "")
	w.RecordMessage(llm.UserText("prior turn mentioning "+staleMarker), llm.Usage{})
	w.RecordMessage(llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("acknowledged " + staleMarker)},
	}, llm.Usage{})
	if err := w.Err(); err != nil {
		t.Fatalf("seed legacy transcript: %v", err)
	}
	staleBytes, err := os.ReadFile(store.MainPath("conv-1"))
	if err != nil {
		t.Fatalf("read seeded transcript: %v", err)
	}

	disableTools := func([]actool.CoreTool) []actool.CoreTool { return nil }

	t.Run("fresh_conversation_with_reused_numeric_id_is_isolated", func(t *testing.T) {
		key, err := db.NewConversationSessionKey()
		if err != nil {
			t.Fatal(err)
		}
		fresh := &db.Conversation{
			ID:         1,
			AgentKey:   "auto",
			Title:      "fresh conversation",
			SessionKey: key,
		}
		if fresh.TranscriptKey() != key || fresh.TranscriptKey() == "conv-1" {
			t.Fatalf("unexpected fresh TranscriptKey: %q", fresh.TranscriptKey())
		}

		prov := &captureMessagesProvider{}
		ca := agent.NewChatAgent(prov, "test-model", dataDir, store, 100000)
		ctx := agent.WithRunToolFilter(t.Context(), disableTools)
		if _, err := ca.Chat(ctx, fresh.AgentKey, fresh.TranscriptKey(), "hello", 1, 0, false, nil); err != nil {
			t.Fatalf("Chat failed: %v", err)
		}

		ids, reqs := prov.snapshot()
		if len(ids) != 1 || ids[0] != key {
			t.Fatalf("provider session ids = %v, want [%s]", ids, key)
		}
		if len(reqs) != 1 {
			t.Fatalf("provider calls = %d, want 1", len(reqs))
		}
		rawMsgs, err := json.Marshal(reqs[0].Messages)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawMsgs), staleMarker) {
			t.Fatalf("stale marker %q leaked into fresh conversation messages: %s", staleMarker, rawMsgs)
		}
		if !strings.Contains(string(rawMsgs), "hello") {
			t.Fatalf("expected user greeting in fresh conversation messages: %s", rawMsgs)
		}
		// New conversation wrote its own transcript and left conv-1.jsonl untouched.
		if _, err := os.Stat(store.MainPath(key)); err != nil {
			t.Fatalf("expected transcript at %s: %v", store.MainPath(key), err)
		}
		afterStale, err := os.ReadFile(store.MainPath("conv-1"))
		if err != nil || !bytes.Equal(afterStale, staleBytes) {
			t.Fatalf("conv-1.jsonl modified unexpectedly (err=%v)", err)
		}
	})

	t.Run("legacy_conversation_without_session_key_falls_back_to_numeric", func(t *testing.T) {
		legacy := &db.Conversation{
			ID:       1,
			AgentKey: "auto",
			Title:    "legacy conversation",
		}
		if got := legacy.TranscriptKey(); got != "conv-1" {
			t.Fatalf("legacy TranscriptKey = %q, want conv-1", got)
		}

		prov := &captureMessagesProvider{}
		ca := agent.NewChatAgent(prov, "test-model", dataDir, store, 100000)
		ctx := agent.WithRunToolFilter(t.Context(), disableTools)
		if _, err := ca.Chat(ctx, legacy.AgentKey, legacy.TranscriptKey(), "hello again", 1, 0, false, nil); err != nil {
			t.Fatalf("Chat failed: %v", err)
		}

		ids, reqs := prov.snapshot()
		if len(ids) != 1 || ids[0] != "conv-1" {
			t.Fatalf("provider session ids = %v, want [conv-1]", ids)
		}
		rawMsgs, err := json.Marshal(reqs[0].Messages)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rawMsgs), staleMarker) {
			t.Fatalf("legacy conversation did not reload conv-1.jsonl history: %s", rawMsgs)
		}
	})
}

func TestChatUploadResolvesConversationSessionKey(t *testing.T) {
	t.Parallel()

	now := time.Now()
	convCols := make([]string, 10)
	const sessionKey = "conv-0123456789abcdef0123456789abcdef"

	t.Run("direct_upload_uses_immutable_session_key_and_matches_agent_base_dir", func(t *testing.T) {
		workDir := t.TempDir()
		pgDB, _ := newFakePolicyDB(t, func(_ context.Context, query string) (driver.Rows, error) {
			if strings.Contains(query, "FROM conversations") {
				return &fakePolicySQLRows{
					cols: convCols,
					rows: [][]driver.Value{{int64(1), "assistant", "fresh", nil, nil, now, now, false, true, sessionKey}},
				}, nil
			}
			return &fakePolicySQLRows{}, nil
		})
		s := &Server{m: &Manager{dir: workDir, pg: pgDB}}

		body, ctype := buildUploadMultipart(t, "file", "notes.txt", "UPLOAD_PAYLOAD")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-1", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("chatUpload status = %d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var resp struct {
			Attachments []chatAttachment `json:"attachments"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		wantPath := filepath.Join(workDir, "sessions", sessionKey, "uploads", "notes.txt")
		if len(resp.Attachments) != 1 || resp.Attachments[0].Abs != wantPath {
			t.Fatalf("attachments = %+v, want Abs=%q", resp.Attachments, wantPath)
		}
		raw, err := os.ReadFile(wantPath)
		if err != nil || string(raw) != "UPLOAD_PAYLOAD" {
			t.Fatalf("uploaded file mismatch: raw=%q err=%v", raw, err)
		}
		if _, err := os.Stat(filepath.Join(workDir, "sessions", "conv-1")); !os.IsNotExist(err) {
			t.Fatalf("legacy numeric session dir should not be created: err=%v", err)
		}

		conv := &db.Conversation{ID: 1, SessionKey: sessionKey}
		baseDir := filepath.Join(workDir, "sessions", conv.TranscriptKey())
		composed := composeAgentMessage("inspect attachment", resp.Attachments, baseDir)
		if !strings.Contains(composed, wantPath) {
			t.Fatalf("composeAgentMessage = %q, want path %q", composed, wantPath)
		}
	})

	t.Run("chunked_upload_uses_immutable_session_key", func(t *testing.T) {
		workDir := t.TempDir()
		pgDB, _ := newFakePolicyDB(t, func(_ context.Context, query string) (driver.Rows, error) {
			if strings.Contains(query, "FROM conversations") {
				return &fakePolicySQLRows{
					cols: convCols,
					rows: [][]driver.Value{{int64(1), "assistant", "fresh", nil, nil, now, now, false, true, sessionKey}},
				}, nil
			}
			return &fakePolicySQLRows{}, nil
		})
		s := &Server{m: &Manager{dir: workDir, pg: pgDB}}
		payload := []byte("CHUNKED_PAYLOAD")

		code, initResp := initChunkSession(t, s, map[string]any{
			"target":    "chat",
			"scope":     "session",
			"id":        "conv-1",
			"filename":  "chunk.bin",
			"totalSize": len(payload),
			"chunkSize": len(payload),
		})
		if code != http.StatusOK {
			t.Fatalf("init status = %d resp=%v, want 200", code, initResp)
		}
		uploadID := initResp["uploadId"].(string)
		if rec := putChunkPart(s, uploadID, 0, payload); rec.Code != http.StatusOK {
			t.Fatalf("put chunk status = %d body=%s", rec.Code, rec.Body.String())
		}
		code, compResp := completeChunkSession(t, s, uploadID)
		if code != http.StatusOK {
			t.Fatalf("complete status = %d resp=%v", code, compResp)
		}
		wantPath := filepath.Join(workDir, "sessions", sessionKey, "uploads", "chunk.bin")
		got, err := os.ReadFile(wantPath)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("chunked file mismatch: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(filepath.Join(workDir, "sessions", "conv-1")); !os.IsNotExist(err) {
			t.Fatalf("legacy numeric session dir should not be created: err=%v", err)
		}
	})

	t.Run("legacy_conversation_upload_falls_back_to_numeric_dir", func(t *testing.T) {
		workDir := t.TempDir()
		pgDB, _ := newFakePolicyDB(t, func(_ context.Context, query string) (driver.Rows, error) {
			if strings.Contains(query, "FROM conversations") {
				return &fakePolicySQLRows{
					cols: convCols,
					rows: [][]driver.Value{{int64(2), "assistant", "legacy", nil, nil, now, now, false, true, ""}},
				}, nil
			}
			return &fakePolicySQLRows{}, nil
		})
		s := &Server{m: &Manager{dir: workDir, pg: pgDB}}

		body, ctype := buildUploadMultipart(t, "file", "legacy.txt", "LEGACY_BODY")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-2", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("legacy chatUpload status = %d body=%s, want 200", rec.Code, rec.Body.String())
		}
		wantPath := filepath.Join(workDir, "sessions", "conv-2", "uploads", "legacy.txt")
		raw, err := os.ReadFile(wantPath)
		if err != nil || string(raw) != "LEGACY_BODY" {
			t.Fatalf("legacy uploaded file mismatch: raw=%q err=%v", raw, err)
		}
	})

	t.Run("missing_conversation_returns_404", func(t *testing.T) {
		workDir := t.TempDir()
		pgDB, _ := newFakePolicyDB(t, func(_ context.Context, _ string) (driver.Rows, error) {
			return &fakePolicySQLRows{cols: convCols}, nil
		})
		s := &Server{m: &Manager{dir: workDir, pg: pgDB}}

		body, ctype := buildUploadMultipart(t, "file", "orphan.txt", "NO_CONV")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-999", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("direct upload missing conversation status = %d, want 404", rec.Code)
		}

		code, _ := initChunkSession(t, s, map[string]any{
			"target":    "chat",
			"scope":     "session",
			"id":        "conv-999",
			"filename":  "orphan.bin",
			"totalSize": 10,
			"chunkSize": 10,
		})
		if code != http.StatusNotFound {
			t.Fatalf("chunked upload missing conversation status = %d, want 404", code)
		}
		if _, err := os.Stat(filepath.Join(workDir, "sessions", "conv-999")); !os.IsNotExist(err) {
			t.Fatalf("missing conversation created session dir: err=%v", err)
		}
	})
}
