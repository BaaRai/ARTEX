package db

import (
	"fmt"
	"testing"
	"time"
)

func TestProfileStripReasoningContentRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	p := &LLMProfile{
		Name:   fmt.Sprintf("t-strip-reasoning-%d", time.Now().UnixNano()),
		Format: "openai", Model: "mistral-large-latest", APIKey: "synthetic-key", StripReasoningContent: "on",
	}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, id) })

	loaded, err := d.ProfileByID(id)
	if err != nil || loaded == nil || loaded.StripReasoningContent != "on" {
		t.Fatalf("ProfileByID strip_reasoning_content = %v, %v", loaded, err)
	}
	profiles, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var listed *LLMProfile
	for _, candidate := range profiles {
		if candidate.ID == id {
			listed = candidate
			break
		}
	}
	if listed == nil || listed.StripReasoningContent != "on" {
		t.Fatalf("ListProfiles strip_reasoning_content = %v", listed)
	}

	// Both update branches must retain the setting and the appropriate key.
	loaded.APIKey = ""
	loaded.StripReasoningContent = "off"
	if _, err := d.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	loaded, err = d.ProfileByID(id)
	if err != nil || loaded.StripReasoningContent != "off" || loaded.APIKey != "synthetic-key" {
		t.Fatalf("blank-key update = %v, %v", loaded, err)
	}
	loaded.APIKey = "replacement-key"
	loaded.StripReasoningContent = "on"
	if _, err := d.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	loaded, err = d.ProfileByID(id)
	if err != nil || loaded.StripReasoningContent != "on" || loaded.APIKey != "replacement-key" {
		t.Fatalf("keyed update = %v, %v", loaded, err)
	}
}
