package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestClaudeOAuthProfileToken(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	name := fmt.Sprintf("t-claude-oauth-%d", time.Now().UnixNano())
	id, err := d.SaveProfile(&LLMProfile{Name: name, Format: "anthropic", Model: "claude-test", APIKey: "synthetic-anthropic-key", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	load := func() *LLMProfile {
		t.Helper()
		p, err := d.ProfileByID(id)
		if err != nil || p == nil {
			t.Fatalf("load: %v", err)
		}
		return p
	}
	hint := func() string {
		t.Helper()
		var h string
		if err := d.QueryRow(`SELECT COALESCE(api_key_hint,'') FROM llm_profiles WHERE id=$1`, id).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "claude-oauth", BaseURL: "https://typed.example", Model: "sonnet", Streaming: true}); err != nil {
		t.Fatal(err)
	}
	if p := load(); p.Format != "claude-oauth" || p.APIKey != "" || hint() != "" || p.BaseURL != "" {
		t.Fatalf("stored %q key=%v hint=%q base=%q", p.Format, p.APIKey != "", hint(), p.BaseURL)
	}
	pool, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range pool {
		found = found || m.ID == id
	}
	if !found {
		t.Fatal("a claude-oauth profile without a token stays a pool member (its calls fail with a 401)")
	}

	const token = "sk-ant-oat01-DB-PROFILE-TESTONLY"
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "claude-oauth", Model: "sonnet", APIKey: token, Streaming: true}); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := d.QueryRow(`SELECT COALESCE(api_key,'') FROM llm_profiles WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if p := load(); p.APIKey != token || hint() != "…ONLY" || raw == "" || strings.Contains(raw, "TESTONLY") {
		t.Fatal("the token must be stored sealed, with a hint")
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "claude-oauth", Model: "opus", Streaming: true}); err != nil {
		t.Fatal(err)
	}
	if load().APIKey != token {
		t.Fatal("a blank key must keep the token")
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: name, Format: "claude-oauth", Model: "opus", APIKey: token + "2", Streaming: true}); err != nil {
		t.Fatal(err)
	}
	if load().APIKey != token+"2" {
		t.Fatal("a new token must replace the saved one")
	}
	other := fmt.Sprintf("t-claude-oauth-other-%d", time.Now().UnixNano())
	oid, err := d.SaveProfile(&LLMProfile{Name: other, Format: "anthropic", Model: "claude-test", APIKey: "synthetic-anthropic-key", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, oid)
	if _, err := d.SaveProfile(&LLMProfile{ID: oid, Name: other, Format: "claude-oauth", Model: "opus", Streaming: true}); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.ProfileByID(oid); p == nil || p.APIKey != "" {
		t.Fatal("switching to claude-oauth must drop the previous format's key")
	}
}

func TestTaskLLMWaitCredential(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('llm wait fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('llm wait', 'llm wait', 'llm wait', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) //nolint:errcheck // after the task (defers run last-in first-out)
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)       //nolint:errcheck
	const login = "token:0123456789abcdef"
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	if first, err := d.SetTaskLLMWait(taskID, until, "held", login); err != nil || !first {
		t.Fatalf("first wait: %v %v", first, err)
	}
	if again, err := d.SetTaskLLMWait(taskID, until.Add(time.Hour), "held longer", login); err != nil || again {
		t.Fatalf("second wait: %v %v", again, err)
	}
	waits, err := d.TaskLLMWaits()
	if err != nil {
		t.Fatal(err)
	}
	var got *TaskLLMWait
	for i := range waits {
		if waits[i].TaskID == taskID {
			got = &waits[i]
		}
	}
	if got == nil || got.Credential != login || !got.Until.Equal(until.Add(time.Hour)) || got.Reason != "held longer" {
		t.Fatalf("wait %+v", got)
	}
	cleared, credential, _, err := d.ClearTaskLLMWait(taskID)
	if err != nil || !cleared || credential != login {
		t.Fatalf("clear: %v %q %v", cleared, credential, err)
	}
	if cleared, _, _, err := d.ClearTaskLLMWait(taskID); err != nil || cleared {
		t.Fatalf("second clear: %v %v", cleared, err)
	}
}
