package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestChatGPTProfileAssociation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a, err := d.CreateChatGPTAccount(ctx, "fake-profile-client", "fake-subject", "fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, a.ID)
	p := &LLMProfile{Name: "fake-chatgpt-profile", Format: "chatgpt-plan", Model: "fake", ChatGPTAccountID: &a.ID}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	got, err := d.ProfileByID(id)
	if err != nil || got.ChatGPTAccountID == nil || *got.ChatGPTAccountID != a.ID {
		t.Fatalf("association: %+v %v", got, err)
	}
	listed, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range listed {
		if p.ID == id {
			found = p.ChatGPTAccountID != nil && *p.ChatGPTAccountID == a.ID
		}
	}
	if !found {
		t.Fatal("association missing from list")
	}
	eligible := func() bool {
		profiles, err := d.PoolProfiles()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range profiles {
			if p.ID == id {
				raw, _ := json.Marshal(p)
				if strings.Contains(string(raw), "fake-access") {
					t.Fatal("serialized token")
				}
				return true
			}
		}
		return false
	}
	if eligible() {
		t.Fatal("empty session eligible")
	}
	token := ChatGPTTokens{AccessToken: "fake-access", Scope: "openid chatgpt.tokens.use.direct.extra"}
	set := func() {
		t.Helper()
		if err := d.WithChatGPTTokens(ctx, a.ID, func(ChatGPTAccount, ChatGPTTokens) (*ChatGPTTokens, error) { return &token, nil }); err != nil {
			t.Fatal(err)
		}
	}
	set()
	if eligible() {
		t.Fatal("partial scope match eligible")
	}
	token.Scope = "openid chatgpt.tokens.use.direct"
	set()
	if !eligible() {
		t.Fatal("authorized session missing from pool")
	}
	got.Name = "fake-chatgpt-profile-renamed"
	if _, err = d.SaveProfile(got); err != nil {
		t.Fatal(err)
	}
	got, err = d.ProfileByID(id)
	if err != nil || got.ChatGPTAccountID == nil || *got.ChatGPTAccountID != a.ID {
		t.Fatal("update lost association", err)
	}
	if _, err = d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	got, err = d.ProfileByID(id)
	if err != nil || got.ChatGPTAccountID != nil || eligible() {
		t.Fatal("deleted account remains associated or eligible", err)
	}
}

func TestChatGPTRegistrationAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a := ChatGPTAccount{ClientID: "fake-atomic-client", Subject: "subject", Label: "atomic"}
	tokens := ChatGPTTokens{AccessToken: "fake-access", IDToken: "fake-identity", RefreshToken: "fake-refresh", Scope: "chatgpt.tokens.use.direct"}
	if _, err = d.SaveChatGPTRegistration(ctx, a, ChatGPTTokens{}); err == nil {
		t.Fatal("missing credentials accepted")
	}
	var n int
	if err = d.QueryRow(`SELECT count(*) FROM chatgpt_accounts WHERE client_id=$1`, a.ClientID).Scan(&n); err != nil || n != 0 {
		t.Fatal("partial account created", err)
	}
	disabled := tokens
	disabled.AccessToken = ""
	disabled.Scope = "openid profile"
	disabledAccount, err := d.SaveChatGPTRegistration(ctx, a, disabled)
	if err != nil {
		t.Fatal("disabled sign-in should be saved", err)
	}
	defer d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, disabledAccount.ID)
	if _, err = d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, disabledAccount.ID); err != nil {
		t.Fatal(err)
	}
	missingAccess := tokens
	missingAccess.AccessToken = ""
	if _, err = d.SaveChatGPTRegistration(ctx, a, missingAccess); err == nil {
		t.Fatal("direct scope without access token accepted")
	}
	a, err = d.SaveChatGPTRegistration(ctx, a, tokens)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, a.ID)
	stale := a
	a.Label = "renamed"
	tokens.AccessToken = "new-access"
	a, err = d.SaveChatGPTRegistration(ctx, a, tokens)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.SaveChatGPTRegistration(ctx, stale, tokens); !errors.Is(err, ErrChatGPTRegistrationChanged) {
		t.Fatal("stale update accepted", err)
	}
	a.Subject = "other"
	if _, err = d.SaveChatGPTRegistration(ctx, a, tokens); !errors.Is(err, ErrChatGPTRegistrationChanged) {
		t.Fatal("identity change accepted", err)
	}
}
