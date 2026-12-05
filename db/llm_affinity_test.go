package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
)

func TestAffinityProfileRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p := &LLMProfile{Name: fmt.Sprintf("affinity-%d", time.Now().UnixNano()), Format: "openai", Model: "test", APIKey: "test-key"}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	defer d.Exec("DELETE FROM llm_profiles WHERE id=$1", id)
	check := func(want llmpolicy.Options, key string) {
		t.Helper()
		got, err := d.ProfileByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Options != want || got.APIKey != key {
			t.Fatalf("settings=%+v want=%+v key preserved=%t", got.Options, want, got.APIKey == key)
		}
	}
	check(llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}, "test-key")
	p.APIKey = ""
	p.Options = llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "session"}
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	check(p.Options, "test-key")
	p.APIKey = "replacement"
	p.SessionHeaderKey = "X-Custom"
	p.Options = llmpolicy.Options{SessionHeaderMode: "custom", SessionRecoveryMode: "auto", PromptCacheKeyMode: "off"}
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	check(p.Options, "replacement")
}
func TestAffinityMigrationPreservesExplicitModes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// A connection-local temporary table isolates legacy rows from other tests.
	if _, err := tx.Exec("CREATE TEMP TABLE llm_profiles(id integer,session_header_key text NOT NULL) ON COMMIT DROP; INSERT INTO llm_profiles VALUES(1,''),(2,'X-Session-ID')"); err != nil {
		t.Fatal(err)
	}
	start := strings.Index(schemaSQL, "-- NULL marks only the first migration")
	if start < 0 {
		t.Fatal("migration block missing")
	}
	end := strings.Index(schemaSQL[start:], "-- Per-profile retry overrides")
	if end < 0 {
		t.Fatal("migration block missing")
	}
	migration := schemaSQL[start : start+end]
	if _, err := tx.Exec(migration); err != nil {
		t.Fatal(err)
	}
	check := func(id int, want string) {
		t.Helper()
		var mode string
		if err := tx.QueryRow("SELECT session_header_mode FROM llm_profiles WHERE id=$1", id).Scan(&mode); err != nil {
			t.Fatal(err)
		}
		if mode != want {
			t.Fatalf("id=%d mode=%s want=%s", id, mode, want)
		}
	}
	check(1, "auto")
	check(2, "custom")
	if _, err := tx.Exec("UPDATE llm_profiles SET session_header_mode='off' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(migration); err != nil {
		t.Fatal(err)
	}
	check(1, "off")
	check(2, "custom")
}
