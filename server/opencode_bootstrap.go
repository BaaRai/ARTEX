package server

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const openCodeConsoleProfileName = "opencode-console"

type openCodeConsoleSettings struct {
	APIKey string
	Plan   string
	Model  string
}

func openCodeConsoleSettingsFromEnv() (openCodeConsoleSettings, bool) {
	s := openCodeConsoleSettings{
		APIKey: strings.TrimSpace(os.Getenv("ARTEX_OPENCODE_CONSOLE_API_KEY")),
		Plan:   strings.TrimSpace(os.Getenv("ARTEX_OPENCODE_CONSOLE_PLAN")),
		Model:  strings.TrimSpace(os.Getenv("ARTEX_OPENCODE_CONSOLE_MODEL")),
	}
	if s.APIKey == "" {
		return s, false
	}
	if s.Model == "" {
		s.Model = "gpt-6-luna"
	}
	return s, true
}

func openCodeConsoleBaseURL(plan string) (string, string, error) {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case "", "payg", "zen", "console":
		return "https://opencode.ai/inference/openai/v1", "payg", nil
	case "go", "opencode-go":
		return "https://opencode.ai/inference/go/openai/v1", "go", nil
	default:
		return "", "", fmt.Errorf("unsupported ARTEX_OPENCODE_CONSOLE_PLAN %q (use payg or go)", plan)
	}
}

func seedOpenCodeConsoleProfile(pg *db.DB) error {
	s, ok := openCodeConsoleSettingsFromEnv()
	if !ok {
		return nil
	}
	baseURL, plan, err := openCodeConsoleBaseURL(s.Plan)
	if err != nil {
		return err
	}
	sessionHeaderKey := ""
	if plan == "go" {
		sessionHeaderKey = "x-opencode-session"
	}
	profiles, err := pg.ListProfiles()
	if err != nil {
		return fmt.Errorf("list LLM profiles: %w", err)
	}
	var existing *db.LLMProfile
	for _, p := range profiles {
		if p.Name == openCodeConsoleProfileName {
			existing = p
			break
		}
	}
	want := &db.LLMProfile{
		Name:             openCodeConsoleProfileName,
		Format:           "openai",
		BaseURL:          baseURL,
		Model:            s.Model,
		APIKey:           s.APIKey,
		UserAgent:        "artex/1.0",
		SessionHeaderKey: sessionHeaderKey,
		Streaming:        true,
	}
	if existing != nil {
		stored, err := pg.ProfileByID(existing.ID)
		if err != nil {
			return fmt.Errorf("load LLM profile %q: %w", openCodeConsoleProfileName, err)
		}
		if stored == nil {
			want.ID = existing.ID
		} else {
			want.ID = stored.ID
		}
		if sameOpenCodeConsoleProfile(stored, want) {
			if stored.IsDefault {
				log.Printf("[opencode-console] profile %q already active (%s / %s)", openCodeConsoleProfileName, plan, want.Model)
				return nil
			}
			if err := pg.SetActiveProfile(stored.ID); err != nil {
				return fmt.Errorf("activate LLM profile %q: %w", openCodeConsoleProfileName, err)
			}
			log.Printf("[opencode-console] activated existing profile %q (%s / %s)", openCodeConsoleProfileName, plan, want.Model)
			return nil
		}
	}
	id, err := pg.SaveProfile(want)
	if err != nil {
		return fmt.Errorf("save LLM profile %q: %w", openCodeConsoleProfileName, err)
	}
	if err := pg.SetActiveProfile(id); err != nil {
		return fmt.Errorf("activate LLM profile %q: %w", openCodeConsoleProfileName, err)
	}
	verb := "created"
	if want.ID != 0 {
		verb = "updated"
	}
	log.Printf("[opencode-console] %s and activated profile %q (%s / %s)", verb, openCodeConsoleProfileName, plan, want.Model)
	return nil
}

func sameOpenCodeConsoleProfile(a, b *db.LLMProfile) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Format == b.Format &&
		a.BaseURL == b.BaseURL &&
		a.Model == b.Model &&
		a.APIKey == b.APIKey &&
		a.UserAgent == b.UserAgent &&
		a.SessionHeaderKey == b.SessionHeaderKey &&
		a.Streaming == b.Streaming
}
