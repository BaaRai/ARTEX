package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/internal/egressroute"
)

// routeWebSearch replaces the web_search tool of the SDK, whose proxy is fixed for
// the session, by one that follows the egress route of the panel and proxyNow, which
// may be nil. Without a VPN the options stay as they are.
func routeWebSearch(opts *agentcore.Options, proxyNow func() string) {
	if !opts.EnableWebSearch || !egressroute.Enabled() {
		return
	}
	cfg := actool.WebSearchConfig{
		Backend:         opts.WebSearchBackend,
		BraveAPIKey:     opts.BraveSearchAPIKey,
		TavilyAPIKey:    opts.TavilySearchAPIKey,
		KeenableAPIKey:  opts.KeenableSearchAPIKey,
		KeenableTitle:   opts.KeenableSearchTitle,
		DeepSeekBaseURL: opts.DeepSeekSearchBaseURL,
		DeepSeekAPIKey:  opts.DeepSeekSearchAPIKey,
		DeepSeekModel:   opts.DeepSeekSearchModel,
		Proxy:           opts.WebSearchProxy,
		CACert:          opts.WebSearchCACert,
		InsecureTLS:     opts.WebSearchInsecureTLS,
	}
	opts.EnableWebSearch = false
	direct, err := actool.NewWebSearch(cfg)
	if err != nil {
		return // the SDK drops a misconfigured tool too
	}
	opts.Tools = append(slices.Clone(opts.Tools), &routedWebSearch{CoreTool: direct, cfg: cfg, proxyNow: proxyNow})
}

// routedWebSearch searches through the VPN while that is on, else like the embedded
// tool.
type routedWebSearch struct {
	actool.CoreTool
	cfg      actool.WebSearchConfig
	proxyNow func() string

	mu  sync.Mutex
	via map[string]actool.CoreTool // by proxy, at most one
}

func (t *routedWebSearch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	// A search under way must not go on directly once the VPN is on.
	ctx, done := egressroute.Pin(ctx)
	defer done()
	tool, proxy := t.CoreTool, t.cfg.Proxy
	socks, err := egressroute.TargetProxy(nil)
	switch {
	case socks != nil:
		proxy = socks.String()
	case t.proxyNow != nil:
		proxy = strings.TrimSpace(t.proxyNow())
	}
	if err == nil && proxy != t.cfg.Proxy {
		tool, err = t.through(proxy)
	}
	if err != nil {
		return actool.Errorf("web search: " + err.Error()), nil
	}
	return tool.Call(ctx, input, tc)
}

func (t *routedWebSearch) through(proxy string) (actool.CoreTool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tool := t.via[proxy]; tool != nil {
		return tool, nil
	}
	cfg := t.cfg
	cfg.Proxy = proxy
	tool, err := actool.NewWebSearch(cfg)
	if err != nil {
		return nil, err
	}
	t.via = map[string]actool.CoreTool{proxy: tool}
	return tool, nil
}
