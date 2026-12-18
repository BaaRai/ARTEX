package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Model lists of a claude-oauth profile. The picker shows the Models API list
// for the token (ListClaudeAPIModels); when that fails or is empty, the server
// falls back to the list Claude Code's /model picker offers (ListClaudeModels,
// the sidecar's models command).

// ClaudeModel is one entry of a claude-oauth model list.
type ClaudeModel struct {
	Value         string `json:"value"`
	ResolvedModel string `json:"resolved_model,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Description   string `json:"description,omitempty"`
}

const bridgeModelsTimeout = 60 * time.Second

type bridgeModelsOptions struct {
	OAuthToken string `json:"oauth_token,omitempty"`
	Proxy      string `json:"proxy,omitempty"`
}

type bridgeModelsCmd struct {
	Type    string              `json:"type"`
	ID      string              `json:"id"`
	Options bridgeModelsOptions `json:"options"`
}

// ListClaudeModels asks the sidecar for the models Claude Code offers the
// profile's token. No model request is made.
func ListClaudeModels(ctx context.Context, token, proxy string) ([]ClaudeModel, error) {
	return sharedBridgeHost().listModels(ctx, token, proxy)
}

func (h *bridgeHost) listModels(ctx context.Context, token, proxy string) ([]ClaudeModel, error) {
	proxy = strings.TrimSpace(proxy)
	if err := validateClaudeBridgeProxy(proxy); err != nil {
		return nil, err
	}
	token, err := resolveClaudeToken(token)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, bridgeModelsTimeout)
	defer cancel()
	proc, err := h.ensure(ctx)
	if err != nil {
		return nil, err
	}
	id := h.nextID("m")
	sub, err := h.subscribe(proc, id)
	if err != nil {
		return nil, err
	}
	defer h.unsubscribe(id, sub)
	cmd := bridgeModelsCmd{Type: "models", ID: id, Options: bridgeModelsOptions{OAuthToken: token, Proxy: proxy}}
	if err := proc.send(cmd); err != nil {
		return nil, err
	}
	for {
		ev, err := sub.next(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
				return nil, errors.New("claude-oauth: the model list did not arrive in time")
			}
			return nil, err
		}
		switch ev.Type {
		case "models":
			out := make([]ClaudeModel, 0, len(ev.Models))
			for _, m := range ev.Models {
				if m.Value = strings.TrimSpace(m.Value); m.Value != "" {
					out = append(out, m)
				}
			}
			return out, nil
		case "error":
			if ev.Error != nil {
				return nil, ev.Error.err()
			}
			return nil, fmt.Errorf("claude-oauth: bridge: %s", scrubBridgeText(ev.Message))
		}
	}
}

var claudeModelsAPIBase = "https://api.anthropic.com"

const claudeModelsAPIMaxPages = 20

type claudeAPIModelsPage struct {
	Data []struct {
		ID          string     `json:"id"`
		DisplayName string     `json:"display_name"`
		RetiresAt   *time.Time `json:"retires_at"`
	} `json:"data"`
	HasMore bool   `json:"has_more"`
	LastID  string `json:"last_id"`
}

// ListClaudeAPIModels reads GET /v1/models with the profile's token through
// client, skipping retired models. A 401 is a ClaudeAuthError.
func ListClaudeAPIModels(ctx context.Context, client *http.Client, token string) ([]ClaudeModel, error) {
	token, err := resolveClaudeToken(token)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []ClaudeModel
	after := ""
	for range claudeModelsAPIMaxPages {
		q := url.Values{"limit": {"1000"}}
		if after != "" {
			q.Set("after_id", after)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, claudeModelsAPIBase+"/v1/models?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("anthropic-beta", "oauth-2025-04-20")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, &ClaudeAuthError{detail: "the Models API rejected the token"}
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("claude-oauth: the Models API answered %d", resp.StatusCode)
		}
		if err != nil {
			return nil, err
		}
		var page claudeAPIModelsPage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("claude-oauth: Models API response: %w", err)
		}
		for _, m := range page.Data {
			if id := strings.TrimSpace(m.ID); id != "" && (m.RetiresAt == nil || m.RetiresAt.After(now)) {
				out = append(out, ClaudeModel{Value: id, DisplayName: m.DisplayName})
			}
		}
		if !page.HasMore || page.LastID == "" || page.LastID == after {
			break
		}
		after = page.LastID
	}
	return out, nil
}
