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

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// BackendSearXNG is the web_search backend that queries a self-hosted SearXNG
// instance (https://docs.searxng.org). It needs no API key: the operator runs
// the instance (see docker-compose.searxng.yml) and points ARTEX at its base
// URL. Norma owns the other backends; this one lives here so it ships without a
// Norma release, and is built as the same "web_search" tool with the same
// result shape.
const BackendSearXNG = "searxng"

// searxngMaxBody bounds the response read; a result page is a few hundred KiB at most.
const searxngMaxBody = 2 << 20

// NormalizeSearXNGURL validates an operator-supplied SearXNG base URL and returns
// it without a trailing slash or "/search" suffix. Only http(s) with a host is
// accepted, and credentials in the URL are refused: the value is stored in
// clear and echoed by the settings API.
func NormalizeSearXNGURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("searxng base URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("searxng base URL must be an http(s) URL with a host, e.g. http://searxng:8080")
	}
	if u.User != nil {
		return "", errors.New("searxng base URL must not contain credentials")
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/search")
	return strings.TrimRight(u.String(), "/"), nil
}

type searxngProvider struct {
	endpoint string // <base>/search
	client   *http.Client
}

// newSearXNGProvider builds the provider for baseURL. proxy is the dedicated
// search egress proxy (http/https/socks5); empty = direct.
func newSearXNGProvider(baseURL, proxy string) (*searxngProvider, error) {
	base, err := NormalizeSearXNGURL(baseURL)
	if err != nil {
		return nil, err
	}
	if base == "" {
		return nil, errors.New("web_search: backend \"searxng\" requires the SearXNG base URL")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if p := strings.TrimSpace(proxy); p != "" {
		pu, err := url.Parse(p)
		if err != nil {
			return nil, fmt.Errorf("web_search: invalid search proxy: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &searxngProvider{endpoint: base + "/search", client: &http.Client{Transport: tr, Timeout: 25 * time.Second}}, nil
}

func (p *searxngProvider) Name() string { return BackendSearXNG }

func (p *searxngProvider) Search(ctx context.Context, query string, limit int) ([]actool.SearchResult, error) {
	q := url.Values{"q": {query}, "format": {"json"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ARTEX")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, searxngMaxBody))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusForbidden:
		return nil, errors.New("searxng returned 403: enable the json format (search.formats: [html, json] in settings.yml) and disable the bot limiter for this client")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("searxng returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("searxng returned a non-JSON response (is the base URL the SearXNG root?): %w", err)
	}
	out := make([]actool.SearchResult, 0, limit)
	for _, r := range parsed.Results {
		if len(out) >= limit {
			break
		}
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		out = append(out, actool.SearchResult{Title: r.Title, URL: r.URL, Description: r.Content, Position: len(out) + 1})
	}
	return out, nil
}

// SearXNGProbe runs a one-off search against baseURL for the settings page's
// Test button, the counterpart of actool.WebSearchProbe for the other backends.
func SearXNGProbe(ctx context.Context, baseURL, proxy, query string, limit int) ([]actool.SearchResult, error) {
	p, err := newSearXNGProvider(baseURL, proxy)
	if err != nil {
		return nil, err
	}
	return p.Search(ctx, query, limit)
}

// normaWebSearch reports whether agentcore should build web_search itself.
// With the searxng backend ARTEX builds it (withSearXNG), so Norma's own
// tool stays off, otherwise it would reject the unknown backend name.
func (o WebSearchOpts) normaWebSearch() bool { return o.Enabled && o.Backend != BackendSearXNG }

// withSearXNG returns tools plus the SearXNG-backed web_search tool when that
// backend is selected and configured; otherwise tools unchanged. A bad URL drops
// the tool like Norma does for a misconfigured backend: the rest of the agent
// stays usable. tools is not modified.
func (o WebSearchOpts) withSearXNG(tools []actool.CoreTool) []actool.CoreTool {
	if !o.Enabled || o.Backend != BackendSearXNG {
		return tools
	}
	prov, err := newSearXNGProvider(o.SearXNGURL, o.Proxy)
	if err != nil {
		return tools
	}
	return append(tools[:len(tools):len(tools)], newSearXNGTool(prov))
}

// newSearXNGTool mirrors Norma's web_search tool (name, schema, permission,
// output) so the model sees one tool whichever backend runs it.
func newSearXNGTool(prov *searxngProvider) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "web_search",
		Description: "Search the web and return a ranked list of results (title, URL, description) — metadata only, up to 5 by default. Use WebFetch to read the full content of a specific URL. This makes an external network request.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "The search query."},
				"limit": map[string]any{"type": "integer", "description": "Maximum number of results to return (1-20). Default 5.", "minimum": 1, "maximum": 20},
			},
			"required": []any{"query"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(input, &in)
			return permission.AskUser("web search: " + in.Query)
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Result{}, err
			}
			query := strings.TrimSpace(in.Query)
			if query == "" {
				return actool.Errorf("Error: query must not be empty"), nil
			}
			limit := min(max(in.Limit, 0), 20)
			if limit == 0 {
				limit = 5
			}
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			results, err := prov.Search(cctx, query, limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("Error searching web via %s: %s", prov.Name(), err.Error())), nil
			}
			out, _ := json.MarshalIndent(map[string]any{"backend": prov.Name(), "query": query, "results": results}, "", "  ")
			if len(out) > 50000 {
				out = out[:50000]
			}
			return actool.Text(string(out)), nil
		},
	})
}
