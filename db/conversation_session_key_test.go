package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNewConversationSessionKey(t *testing.T) {
	t.Parallel()
	seen := make(map[string]struct{}, 64)
	for range 64 {
		key, err := NewConversationSessionKey()
		if err != nil {
			t.Fatalf("NewConversationSessionKey: %v", err)
		}
		if !IsGeneratedConversationSessionKey(key) {
			t.Fatalf("key %q failed format validation", key)
		}
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate session key generated: %q", key)
		}
		seen[key] = struct{}{}
	}
	for _, bad := range []string{
		"",
		"conv-1",
		"conv-0123456789abcdef",
		"conv-0123456789ABCDEF0123456789ABCDEF",
		"conv-0123456789abcdef0123456789abcdeg",
		"other-0123456789abcdef0123456789abcdef",
		"conv-0123456789abcdef0123456789abcdef0",
	} {
		if IsGeneratedConversationSessionKey(bad) {
			t.Fatalf("IsGeneratedConversationSessionKey(%q) = true, want false", bad)
		}
	}
}

func TestConversationTranscriptKey(t *testing.T) {
	t.Parallel()
	var nilConv *Conversation
	if got := nilConv.TranscriptKey(); got != "" {
		t.Fatalf("nil Conversation.TranscriptKey() = %q, want empty", got)
	}

	key, err := NewConversationSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	fresh := &Conversation{ID: 1, AgentKey: "assistant", Title: "fresh", SessionKey: key}
	if got := fresh.TranscriptKey(); got != key {
		t.Fatalf("fresh.TranscriptKey() = %q, want %q", got, key)
	}
	// SessionKey is internal to on-disk storage and omitted from JSON API responses.
	raw, err := json.Marshal(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) || strings.Contains(string(raw), "session_key") {
		t.Fatalf("Conversation JSON leaked session key: %s", raw)
	}

	legacy := &Conversation{ID: 42, AgentKey: "assistant", Title: "legacy"}
	if got := legacy.TranscriptKey(); got != "conv-42" {
		t.Fatalf("legacy.TranscriptKey() = %q, want conv-42", got)
	}

	if got := (DeletedConversation{ID: 7, SessionKey: key}).TranscriptKey(); got != key {
		t.Fatalf("DeletedConversation.TranscriptKey() = %q, want %q", got, key)
	}
	if got := (DeletedConversation{ID: 7}).TranscriptKey(); got != "conv-7" {
		t.Fatalf("legacy DeletedConversation.TranscriptKey() = %q, want conv-7", got)
	}
}

func TestConversationSessionKeyPersistence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	first, err := d.CreateConversation("mainagent", fmt.Sprintf("session-key-1-%d", suffix), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.CreateConversation("mainagent", fmt.Sprintf("session-key-2-%d", suffix), nil)
	if err != nil {
		_ = d.DeleteConversation(first.ID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteConversation(first.ID)
		_ = d.DeleteConversation(second.ID)
	})

	if !IsGeneratedConversationSessionKey(first.SessionKey) {
		t.Fatalf("first.SessionKey = %q, want generated conv-<32hex>", first.SessionKey)
	}
	if !IsGeneratedConversationSessionKey(second.SessionKey) {
		t.Fatalf("second.SessionKey = %q, want generated conv-<32hex>", second.SessionKey)
	}
	if first.SessionKey == second.SessionKey {
		t.Fatalf("distinct conversations shared session key %q", first.SessionKey)
	}

	loaded, err := d.GetConversation(first.ID)
	if err != nil || loaded == nil {
		t.Fatalf("GetConversation(%d) = %v, %v", first.ID, loaded, err)
	}
	if loaded.SessionKey != first.SessionKey {
		t.Fatalf("GetConversation session_key = %q, want %q", loaded.SessionKey, first.SessionKey)
	}

	renamed := "renamed-session-key"
	updated, err := d.UpdateConversation(first.ID, ConversationPatch{Title: &renamed})
	if err != nil || updated == nil {
		t.Fatalf("UpdateConversation(%d) = %v, %v", first.ID, updated, err)
	}
	if updated.SessionKey != first.SessionKey {
		t.Fatalf("UpdateConversation changed session_key from %q to %q", first.SessionKey, updated.SessionKey)
	}

	list, err := d.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	found := map[int64]string{}
	for _, c := range list {
		if c.ID == first.ID || c.ID == second.ID {
			found[c.ID] = c.SessionKey
		}
	}
	if found[first.ID] != first.SessionKey || found[second.ID] != second.SessionKey {
		t.Fatalf("ListConversations session keys = %v, want %d:%q and %d:%q", found, first.ID, first.SessionKey, second.ID, second.SessionKey)
	}

	// Simulate a pre-existing row created before session_key existed.
	if _, err := d.Exec(`UPDATE conversations SET session_key='' WHERE id=$1`, second.ID); err != nil {
		t.Fatal(err)
	}
	legacy, err := d.GetConversation(second.ID)
	if err != nil || legacy == nil {
		t.Fatalf("GetConversation(%d) = %v, %v", second.ID, legacy, err)
	}
	if want := fmt.Sprintf("conv-%d", second.ID); legacy.TranscriptKey() != want {
		t.Fatalf("legacy TranscriptKey() = %q, want %q", legacy.TranscriptKey(), want)
	}

	deleted, err := d.DeleteConversationsWithKeys([]int64{first.ID, second.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 2 {
		t.Fatalf("DeleteConversationsWithKeys returned %d rows, want 2", len(deleted))
	}
	gotKeys := map[int64]string{}
	for _, item := range deleted {
		gotKeys[item.ID] = item.TranscriptKey()
	}
	if gotKeys[first.ID] != first.SessionKey {
		t.Fatalf("deleted first TranscriptKey = %q, want %q", gotKeys[first.ID], first.SessionKey)
	}
	if want := fmt.Sprintf("conv-%d", second.ID); gotKeys[second.ID] != want {
		t.Fatalf("deleted legacy TranscriptKey = %q, want %q", gotKeys[second.ID], want)
	}
}
