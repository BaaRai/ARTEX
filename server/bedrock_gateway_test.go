package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func isolateBedrockProfileAWSCredentials(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
		"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_SDK_LOAD_CONFIG",
		"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ENDPOINT_URL_STS",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_EC2_METADATA_SERVICE_ENDPOINT", "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
	} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func TestHasAWSCredentialEnvIgnoresBlankValues(t *testing.T) {
	for _, key := range awsCredentialEnv {
		t.Setenv(key, "")
	}
	if hasAWSCredentialEnv() {
		t.Error("empty AWS variables counted as credentials")
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", " 	 ")
	if hasAWSCredentialEnv() {
		t.Error("whitespace-only AWS variable counted as credentials")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "synthetic-key")
	if !hasAWSCredentialEnv() {
		t.Error("non-empty AWS credential was ignored")
	}
}

func TestCaptureAndScrubBedrockAWSEnv(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider string
		profiles []*db.LLMProfile
		listErr  error
		blank    bool
		capture  bool
	}{
		{name: "other provider", provider: "openai", profiles: []*db.LLMProfile{{Format: "openai", IsDefault: true}}},
		{name: "env Bedrock", provider: " Bedrock ", capture: true},
		{name: "env Bedrock with blank credentials", provider: "bedrock", blank: true},
		{name: "env Bedrock with saved default", provider: "bedrock", profiles: []*db.LLMProfile{{Format: "openai", IsDefault: true}}, capture: true},
		{name: "active profile", profiles: []*db.LLMProfile{{Format: "bedrock", IsDefault: true}}, capture: true},
		{name: "standby profile", provider: "openai", profiles: []*db.LLMProfile{{Format: "openai", IsDefault: true}, {Format: "bedrock"}}, capture: true},
		{name: "pool-excluded profile", profiles: []*db.LLMProfile{{Format: "bedrock", PoolExclude: true}}, capture: true},
		{name: "gateway", provider: "bedrock-gateway", profiles: []*db.LLMProfile{{Format: "bedrock-gateway"}}},
		{name: "profile lookup failed", provider: "openai", listErr: errors.New("profile lookup failed")},
		{name: "env Bedrock with failing profile lookup", provider: "bedrock", listErr: errors.New("profile lookup failed"), capture: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateBedrockProfileAWSCredentials(t)
			t.Setenv("ARTEX_LLM_PROVIDER", tc.provider)
			t.Setenv("AWS_REGION", "us-east-1")
			if !tc.blank {
				t.Setenv("AWS_ACCESS_KEY_ID", "synthetic-key")
				t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic-secret")
			}
			t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", " 	 ")
			t.Setenv("AWS_ROLE_SESSION_NAME", " ")

			captured := captureAndScrubBedrockAWSEnv(t.Context(), func(context.Context) ([]*db.LLMProfile, error) {
				if tc.blank {
					t.Error("blank credentials triggered a profile lookup")
				}
				if strings.EqualFold(strings.TrimSpace(tc.provider), "bedrock") {
					t.Error("explicit Bedrock selection triggered a profile lookup")
				}
				return tc.profiles, tc.listErr
			})
			if _, present := os.LookupEnv("AWS_ROLE_SESSION_NAME"); tc.capture && present {
				t.Error("blank AWS_ROLE_SESSION_NAME remains set for the credential provider")
			}
			if (captured != nil) != tc.capture {
				t.Errorf("captured AWS credentials = %v, want %v", captured != nil, tc.capture)
			}
			for _, key := range awsCredentialEnv {
				if _, present := os.LookupEnv(key); present {
					t.Errorf("%s remains set", key)
				}
			}

			cfg := agent.ConfigFrom("bedrock", "test.model", "", "", "").WithBedrockAWSCredentials(captured)
			_, err := cfg.NewProviderWithContext(t.Context())
			if tc.capture && err != nil {
				t.Fatalf("Bedrock could not use captured credentials after scrub: %v", err)
			}
			if !tc.capture && (err == nil || !strings.Contains(err.Error(), "restart ARTEX")) {
				t.Fatalf("Bedrock without captured credentials: got %v, want restart hint", err)
			}
		})
	}
}

func TestBedrockProfileRejectsAPIKey(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	body, _ := json.Marshal(map[string]any{
		"name": "t-bedrock-direct-rejected", "format": "bedrock", "model": "test.model",
		"base_url": "", "api_key": "synthetic-direct-token",
	})
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "does not accept bearer tokens or API keys") || strings.Contains(rec.Body.String(), "synthetic-direct-token") {
		t.Fatalf("direct Bedrock profile key was not rejected safely: HTTP %d %s", rec.Code, rec.Body.String())
	}
}

func TestBedrockProfileSaveBoundsCredentialResolutionByRequest(t *testing.T) {
	skipWithoutDSN(t)
	isolateBedrockProfileAWSCredentials(t)
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte("[default]\nregion = us-east-1\ncredential_process = exec sleep 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SDK_LOAD_CONFIG", "1")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	body, _ := json.Marshal(map[string]any{
		"name": "t-bedrock-request-timeout", "format": "bedrock", "model": "test.model",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(req.Context(), 500*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	start := time.Now()
	s.pgSaveProfile(rec, req)
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("profile save ignored the request deadline: elapsed %s", elapsed)
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "resolve AWS credentials for Bedrock") {
		t.Fatalf("profile save returned HTTP %d %s, want the existing validation error", rec.Code, rec.Body.String())
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range profiles {
		if profile.Name == "t-bedrock-request-timeout" {
			t.Fatal("profile was saved after credential validation timed out")
		}
	}
}

func TestBedrockProfileSaveBoundsReloadCredentialResolutionByRequest(t *testing.T) {
	skipWithoutDSN(t)
	isolateBedrockProfileAWSCredentials(t)
	dir := t.TempDir()
	counter := filepath.Join(dir, "credential-process-ran")
	process := filepath.Join(dir, "credential-process")
	script := "#!/bin/sh\nif [ -e \"" + counter + "\" ]; then sleep 10; else : > \"" + counter + "\"; fi\nprintf '%s\\n' '{\"Version\":1,\"AccessKeyId\":\"synthetic-access\",\"SecretAccessKey\":\"synthetic-secret\"}'\n"
	if err := os.WriteFile(process, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte("[default]\nregion = us-east-1\ncredential_process = "+process+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SDK_LOAD_CONFIG", "1")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-bedrock-reload-timeout", Format: "openai", Model: "test.model", APIKey: "synthetic-token"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	body, _ := json.Marshal(map[string]any{
		"id": id, "name": "t-bedrock-reload-timeout", "format": "bedrock", "model": "test.model",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body))
	ctx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	start := time.Now()
	s.pgSaveProfile(rec, req)
	if elapsed := time.Since(start); elapsed >= 6*time.Second {
		t.Fatalf("profile reload ignored the request deadline: elapsed %s", elapsed)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active_profile_reload":"failed"`) {
		t.Fatalf("profile save returned HTTP %d %s, want committed save with failed reload", rec.Code, rec.Body.String())
	}
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored == nil || stored.Format != "bedrock" {
		t.Fatalf("bounded reload did not preserve committed save: profile=%+v err=%v", stored, err)
	}
}

func TestBedrockGatewaySavedProfileAndConnection(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx := t.Context()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the fake endpoint listens on loopback (test-only guard seam)
	const token = "synthetic-gateway-token"
	const header = "X-Example-Route: synthetic-route"
	var calls atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/bedrock/model/test.model/invoke" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-Example-Route") != "synthetic-route" {
			t.Errorf("unexpected gateway request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"test.model","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer fake.Close()
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-bedrock-server", Format: "bedrock-gateway", Model: "test.model", BaseURL: fake.URL + "/bedrock", APIKey: token, CustomHeaders: header, Streaming: false})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	list, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID != id {
			continue
		}
		b, _ := json.Marshal(llmProfileDTO(p))
		if !strings.Contains(string(b), `"custom_headers_set":true`) || strings.Contains(string(b), token) || strings.Contains(string(b), "synthetic-route") {
			t.Fatal("profile DTO exposed a secret or omitted header status")
		}
	}
	body, _ := json.Marshal(map[string]any{"profile_id": id})
	rec := httptest.NewRecorder()
	s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) || calls.Load() != 1 {
		t.Fatalf("stored profile test failed: HTTP %d %s calls=%d", rec.Code, rec.Body.String(), calls.Load())
	}
	otherCalls := atomic.Int32{}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { otherCalls.Add(1) }))
	defer other.Close()
	body, _ = json.Marshal(map[string]any{"provider": "bedrock-gateway", "model": "test.model", "base_url": other.URL + "/bedrock", "profile_id": id, "streaming": false})
	rec = httptest.NewRecorder()
	s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body)))
	if otherCalls.Load() != 0 || !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatal("stored bearer token was used at a different endpoint")
	}
	body, _ = json.Marshal(map[string]any{"id": id, "name": "t-bedrock-server", "format": "bedrock-gateway", "model": "test.model", "base_url": other.URL + "/bedrock", "api_key": ""})
	rec = httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("endpoint edit without a new token accepted: HTTP %d", rec.Code)
	}
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored.BaseURL != fake.URL+"/bedrock" {
		t.Fatal("rejected endpoint edit changed the saved profile")
	}
	body, _ = json.Marshal(map[string]any{"id": id, "name": "t-bedrock-server", "format": "bedrock-gateway", "model": "test.model", "base_url": other.URL + "/bedrock", "api_key": "synthetic-new-token"})
	rec = httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("endpoint edit with new token returned HTTP %d: %s", rec.Code, rec.Body.String())
	}
	stored, err = m.pg.ProfileByID(id)
	if err != nil || stored.BaseURL != other.URL+"/bedrock" || stored.CustomHeaders != "" {
		t.Fatalf("endpoint edit retained old gateway headers: %v", err)
	}
}

func TestLegacyLLMEndpointDoesNotCarryGatewayHeaders(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const header = "X-Example-Route: synthetic-route"
	oldBase := "http://127.0.0.1:40111/old"
	newBase := "http://127.0.0.1:40112/new"
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "default", Format: "bedrock-gateway", Model: "test.model",
		BaseURL: oldBase, APIKey: "synthetic-old-token", CustomHeaders: header,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the gateway addresses below are loopback (test-only guard seam)
	post := func(baseURL, token string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"provider": "bedrock-gateway", "model": "test.model", "base_url": baseURL, "api_key": token,
		})
		rec := httptest.NewRecorder()
		s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("legacy update returned HTTP %d: %s", rec.Code, rec.Body.String())
		}
	}
	post(oldBase, "")
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored.CustomHeaders != header {
		t.Fatalf("same-endpoint update lost gateway headers: %v", err)
	}
	post(oldBase, "synthetic-rotated-token")
	stored, err = m.pg.ProfileByID(id)
	if err != nil || stored.CustomHeaders != header {
		t.Fatalf("same-endpoint token rotation lost gateway headers: %v", err)
	}
	post(newBase, "synthetic-new-token")
	stored, err = m.pg.ProfileByID(id)
	if err != nil || stored.BaseURL != newBase || stored.CustomHeaders != "" {
		t.Fatalf("endpoint change retained gateway headers: %v", err)
	}
}
