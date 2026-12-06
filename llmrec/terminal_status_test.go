package llmrec

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

// Onda 3.2 flag plumbing: the recorder owns the ctx-carried terminal flag so
// ANY wrapped provider stack (the onda-1 ladder below it) can announce a
// terminal refusal without llmrec importing agent.

func TestRefusalTerminalFlagRoundtrip(t *testing.T) {
	ctx, flag := WithRefusalTerminalFlag(context.Background())
	if got := RefusalTerminalFrom(ctx); got == nil || got.Terminal() {
		t.Fatalf("fresh flag: got=%v", got)
	}
	flag.Set()
	if !flag.Terminal() {
		t.Fatal("Set() not visible through Terminal()")
	}
	// Missing flag on bare ctx = nil (no panic for untouched callers).
	if RefusalTerminalFrom(context.Background()) != nil {
		t.Fatal("bare ctx must carry no flag")
	}
}

type terminalSettingProvider struct{}

func (terminalSettingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

// Simulates what the ladder transport does: stamps the flag found on its ctx.
func (p terminalSettingProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if f := RefusalTerminalFrom(ctx); f != nil {
		f.Set()
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("x")}}, "refusal", llm.Usage{InputTokens: 9, OutputTokens: 1}, nil
}

func openRecTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	return pg
}

func TestRecorderStatusBecomesRefusalTerminalWhenFlagSet(t *testing.T) {
	pg := openRecTestDB(t)
	profile := "rec-term-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })

	rec := Wrap(terminalSettingProvider{}, pg, "model", profile, "", "", func() bool { return false })
	if _, _, _, err := rec.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var status string
	if err := pg.QueryRow(`SELECT status FROM llm_usage WHERE profile_name=$1 ORDER BY ts DESC LIMIT 1`, profile).Scan(&status); err != nil {
		t.Fatalf("query llm_usage: %v", err)
	}
	if status != "refusal_terminal" {
		t.Fatalf("status = %q, want refusal_terminal", status)
	}
}

func TestRecorderStatusStaysOkWithoutFlag(t *testing.T) {
	pg := openRecTestDB(t)
	profile := "rec-plain-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })

	// completeProvider (llmrec_test.go) never touches the flag: parity baseline.
	rec := Wrap(completeProvider{}, pg, "model", profile, "", "", func() bool { return false })
	if _, _, _, err := rec.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var status string
	if err := pg.QueryRow(`SELECT status FROM llm_usage WHERE profile_name=$1 ORDER BY ts DESC LIMIT 1`, profile).Scan(&status); err != nil {
		t.Fatalf("query llm_usage: %v", err)
	}
	if status != "ok" {
		t.Fatalf("status = %q, want ok (parity when no flag)", status)
	}
}
