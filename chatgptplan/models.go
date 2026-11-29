package chatgptplan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Model is a displayable model available to the authenticated ChatGPT account.
// Pass Slug as the model field in a Responses request.
type Model struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
}

// ListModels obtains the account-specific model catalog in server order. Refresh
// it after switching accounts. ModelsEndpoint is an injection point for tests;
// production callers should leave it empty.
func (c Client) ListModels(ctx context.Context, token string) ([]Model, error) {
	if strings.TrimSpace(token) == "" {
		return nil, &StreamError{Kind: "empty_token"}
	}
	endpoint := c.ModelsEndpoint
	if endpoint == "" {
		endpoint = "https://api.openai.com/v1/models"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &StreamError{Kind: "request"}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.safeHTTPClient().Do(req)
	if err != nil {
		return nil, &StreamError{Kind: "transport"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseHTTPError(resp, token)
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, &StreamError{Kind: "interrupted"}
	}
	if len(raw) > limit {
		return nil, &StreamError{Kind: "invalid_catalog"}
	}
	var catalog struct {
		Models []struct {
			Slug        string `json:"slug"`
			DisplayName string `json:"display_name"`
			Visibility  string `json:"visibility"`
		} `json:"models"`
	}
	if json.Unmarshal(raw, &catalog) != nil || catalog.Models == nil {
		return nil, &StreamError{Kind: "invalid_catalog"}
	}
	models := make([]Model, 0, len(catalog.Models))
	for _, m := range catalog.Models {
		if m.Visibility == "list" {
			if m.Slug == "" || m.DisplayName == "" {
				return nil, &StreamError{Kind: "invalid_catalog"}
			}
			models = append(models, Model{Slug: m.Slug, DisplayName: m.DisplayName})
		}
	}
	return models, nil
}
