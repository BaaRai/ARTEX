package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestChatGPTHostID(t *testing.T) {
	dir := t.TempDir()
	ids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			ids[i], err = ChatGPTHostID(dir)
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	for _, id := range ids {
		if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) || id != ids[0] {
			t.Fatal("host ID must be stable across concurrent calls")
		}
	}
	path := filepath.Join(dir, "chatgpt-host-id")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("host ID permissions: %v %v", info, err)
		}
	}
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ChatGPTHostID(dir); err == nil {
		t.Fatal("invalid saved host ID accepted")
	}
}

func TestChatGPTAccountsStorage(t *testing.T) {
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
	a, err := d.CreateChatGPTAccount(ctx, "fake-client-a", "fake-subject", "first", "same@example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, a.ID)
	b, err := d.CreateChatGPTAccount(ctx, "fake-client-b", "fake-subject", "second", "same@example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM chatgpt_accounts WHERE id=$1`, b.ID)
	if _, err = d.CreateChatGPTAccount(ctx, "fake-client-a", "other-subject", "third", ""); err == nil {
		t.Fatal("client must not be rebound")
	}
	tokens := ChatGPTTokens{AccessToken: "fake-access", RefreshToken: "fake-refresh", IDToken: "fake-id", Scope: "openid profile", TokenType: "Bearer"}
	encoded, _ := json.Marshal(tokens)
	if strings.Contains(string(encoded), "fake-") {
		t.Fatal("tokens serialized")
	}
	err = d.WithChatGPTTokens(ctx, a.ID, func(_ ChatGPTAccount, _ ChatGPTTokens) (*ChatGPTTokens, error) { return &tokens, nil })
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	if err = d.QueryRow(`SELECT access_token||refresh_token||id_token FROM chatgpt_accounts WHERE id=$1`, a.ID).Scan(&raw); err != nil || strings.Contains(raw, "fake-") || strings.Count(raw, secretPrefix) != 3 {
		t.Fatal("tokens not encrypted", err)
	}
	err = d.WithChatGPTTokens(ctx, b.ID, func(_ ChatGPTAccount, tokens ChatGPTTokens) (*ChatGPTTokens, error) {
		if tokens.AccessToken != "" {
			t.Error("tokens crossed registrations")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := d.WithChatGPTTokens(ctx, a.ID, func(_ ChatGPTAccount, tokens ChatGPTTokens) (*ChatGPTTokens, error) {
				tokens.RefreshToken += "x"
				return &tokens, nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	err = d.WithChatGPTTokens(ctx, a.ID, func(_ ChatGPTAccount, tokens ChatGPTTokens) (*ChatGPTTokens, error) {
		if tokens.Scope != "openid profile" || tokens.TokenType != "Bearer" {
			t.Error("token metadata lost")
		}
		if tokens.RefreshToken != "fake-refreshxx" {
			t.Error("lost concurrent update")
		}
		return &ChatGPTTokens{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
