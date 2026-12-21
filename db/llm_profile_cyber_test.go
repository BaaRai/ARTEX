package db

import (
	"fmt"
	"testing"
	"time"
)

func TestSaveProfilePreservesConcurrentCyberClearWhenOmitted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	id, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("t-cyber-preserve-%d", time.Now().UnixNano()), Format: "openai-responses",
		Model: "test-model", APIKey: "synthetic-key", CyberAccessProgram: "daybreak_blue",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)

	stale, err := d.ProfileByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveProfile(&LLMProfile{
		ID: id, Name: stale.Name, Format: stale.Format, Model: stale.Model, CyberAccessProgram: "",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveProfilePreservingCyberAccessProgram(stale); err != nil {
		t.Fatal(err)
	}
	got, err := d.ProfileByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.CyberAccessProgram != "" {
		t.Fatalf("stale omitted update restored cyber program %q after explicit clear", got.CyberAccessProgram)
	}
	stale.Format = "openai"
	if _, err := d.SaveProfilePreservingCyberAccessProgram(stale); err != nil {
		t.Fatal(err)
	}
	got, err = d.ProfileByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "openai" || got.CyberAccessProgram != "" {
		t.Fatalf("format change left incompatible cyber program: format=%q program=%q", got.Format, got.CyberAccessProgram)
	}
}
