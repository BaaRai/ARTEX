package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBedrockGatewayHeadersEncryptedAndWriteOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	const headers = "X-Example-Route: synthetic-secret"
	id, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("t-bedrock-%d", time.Now().UnixNano()), Format: "bedrock-gateway", BaseURL: "https://gateway.example.com/bedrock", Model: "test.model", APIKey: "synthetic-token", CustomHeaders: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	var stored string
	if err := d.QueryRow(`SELECT custom_headers FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(stored) || strings.Contains(stored, "synthetic-secret") {
		t.Fatal("headers were stored in plaintext")
	}
	p, err := d.ProfileByID(id)
	if err != nil || p.CustomHeaders != headers {
		t.Fatalf("keyed load failed: %v", err)
	}
	list, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range list {
		if item.ID != id {
			continue
		}
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), "synthetic-secret") || strings.Contains(string(b), "synthetic-token") {
			t.Fatal("profile list leaked a secret")
		}
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: p.Name, Format: p.Format, BaseURL: p.BaseURL, Model: p.Model}); err != nil {
		t.Fatal(err)
	}
	p, err = d.ProfileByID(id)
	if err != nil || p.CustomHeaders != headers {
		t.Fatal("blank update did not preserve headers")
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: p.Name, Format: p.Format, BaseURL: p.BaseURL, Model: p.Model, ClearCustomHeaders: true}); err != nil {
		t.Fatal(err)
	}
	p, err = d.ProfileByID(id)
	if err != nil || p.CustomHeaders != "" {
		t.Fatal("clear did not remove headers")
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: p.Name, Format: p.Format, BaseURL: p.BaseURL, Model: p.Model, APIKey: "synthetic-token", CustomHeaders: headers}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: p.Name, Format: p.Format, BaseURL: "https://other.example.com/bedrock", Model: p.Model}); err != nil {
		t.Fatal(err)
	}
	p, err = d.ProfileByID(id)
	if err != nil || p.APIKey != "" || p.CustomHeaders != "" {
		t.Fatal("direct endpoint edit retained gateway credentials")
	}
}

func TestBedrockGatewayBlankCredentialEditRejectsChangedRoute(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	original := &LLMProfile{
		Name: fmt.Sprintf("t-bedrock-stale-%d", time.Now().UnixNano()), Format: "bedrock-gateway",
		BaseURL: "https://gateway.example.com/bedrock", Proxy: "https://proxy.example.com",
		Model: "test.model", APIKey: "synthetic-token",
	}
	id, err := d.SaveProfile(original)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	original.ID = id

	native := *original
	native.Format, native.BaseURL, native.Proxy, native.APIKey = "bedrock", "", "", ""
	if _, err := d.SaveProfile(&native); err != nil {
		t.Fatal(err)
	}

	staleGatewayEdit := *original
	staleGatewayEdit.APIKey = ""
	if _, err := d.SaveProfileIfRouteUnchanged(&staleGatewayEdit, original.Format, original.BaseURL, original.Proxy); !errors.Is(err, ErrLLMProfileRouteChanged) {
		t.Fatalf("stale blank-token gateway edit error = %v, want route conflict", err)
	}
	stored, err := d.ProfileByID(id)
	if err != nil || stored == nil || stored.Format != "bedrock" || stored.APIKey != "" {
		t.Fatalf("stale gateway edit changed native profile: profile=%+v err=%v", stored, err)
	}
}

func TestBlankAPIKeyEditRejectsConcurrentNativeBedrockConversion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	original := &LLMProfile{
		Name: fmt.Sprintf("t-openai-stale-%d", time.Now().UnixNano()), Format: "openai",
		BaseURL: "https://api.example.com/v1", Model: "test.model", APIKey: "synthetic-token",
	}
	id, err := d.SaveProfile(original)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	original.ID = id

	native := *original
	native.Format, native.BaseURL, native.APIKey = "bedrock", "", ""
	if _, err := d.SaveProfile(&native); err != nil {
		t.Fatal(err)
	}

	staleOpenAIEdit := *original
	staleOpenAIEdit.APIKey = ""
	if _, err := d.SaveProfileIfRouteUnchanged(&staleOpenAIEdit, original.Format, original.BaseURL, original.Proxy); !errors.Is(err, ErrLLMProfileRouteChanged) {
		t.Fatalf("stale blank-key OpenAI edit error = %v, want route conflict", err)
	}
	stored, err := d.ProfileByID(id)
	if err != nil || stored == nil || stored.Format != "bedrock" || stored.APIKey != "" {
		t.Fatalf("stale OpenAI edit changed native profile: profile=%+v err=%v", stored, err)
	}
}

func TestBedrockIAMProfileNeverStoresAPIKeyOrGatewayHeaders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	p := &LLMProfile{
		Name: fmt.Sprintf("t-bedrock-iam-%d", time.Now().UnixNano()), Format: "bedrock",
		Model: "anthropic.claude-test", APIKey: "must-not-be-stored", APIKeyHint: "…ored",
		CustomHeaders: "X-Secret: must-not-be-stored",
	}
	id, err := d.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)
	var key, hint, headers string
	if err := d.QueryRow(`SELECT COALESCE(api_key,''),COALESCE(api_key_hint,''),COALESCE(custom_headers,'') FROM llm_profiles WHERE id=$1`, id).Scan(&key, &hint, &headers); err != nil {
		t.Fatal(err)
	}
	if key != "" || hint != "" || headers != "" {
		t.Fatalf("IAM profile retained profile credentials: key=%q hint=%q headers=%q", key, hint, headers)
	}
}
