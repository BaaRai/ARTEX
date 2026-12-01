package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Autumn-27/artex/accessaudit"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// withWebFetch returns tools plus the WebFetch tool of an agent session. Every
// agent kind builds WebFetch here, one tool per run, so that its configuration
// can depend on the run: every redirect hop goes through the target gate
// (intercept.RedirectCheck), and every connection through the pinned dialer
// (intercept.PinnedDialer), on the client that uses proxy and on the direct
// retry client alike. ctx is the context of the run: when it carries a target
// scope the dialer never connects without one, and when that scope's gate is
// on the direct retry is turned off for the run, since it would leave without
// the proxy. The tool is added after the session's own tools, where agentcore
// adds it, so the tool list keeps its order. caCert is the recording proxy's
// CA, trusted to verify the HTTPS it re-signs. Each call goes through the shared
// egress governor (see governedFetch). tools is not modified.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	dialer := intercept.PinnedDialer("WebFetch", scoped)
	disableDirect := gated
	var sbPolicy *sandbox.EgressPolicy
	if SandboxRequired() {
		pol := SandboxEgressPolicy(ctx)
		sbPolicy = pol
		dialer = sandboxScopeDialContext(pol, dialer)
		disableDirect = true
	}
	webFetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: proxy, CACert: caCert, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if err := intercept.RedirectCheck("WebFetch")(req, via); err != nil {
			return err
		}
		accessaudit.FetchRedirect(req)
		return nil
	},
		DialContext: dialer, DisableDirectRetry: disableDirect})
	// Direct fallback has no per-request callback; only attach exact-URL
	// network evidence when the client cannot silently retry the original URL.
	var wrapped actool.CoreTool = governedFetch{observedFetch{webFetch, proxy == "" || disableDirect}}
	if SandboxRequired() {
		wrapped = &sandboxScopeWebFetchTool{CoreTool: wrapped, policy: sbPolicy}
	}
	return append(tools[:len(tools):len(tools)], wrapped)
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type governedFetch struct {
	actool.CoreTool
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}

// NewWebFetchTool builds a WebFetch tool configured for ctx (including
// ARTEX_SANDBOX=required scope enforcement when SandboxRequired() is true).
func NewWebFetchTool(ctx context.Context, proxy, caCert string) actool.CoreTool {
	tools := withWebFetch(ctx, nil, proxy, caCert)
	return tools[len(tools)-1]
}

// observedFetch keeps the governor/authorization behavior unchanged. A proxy
// fallback-enabled call is recorded only as an attempt, not a network fact.
type observedFetch struct {
	actool.CoreTool
	trace bool
}

func (f observedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) == nil {
		if u, err := url.Parse(in.URL); err == nil && u.Host != "" {
			if f.trace {
				ctx = accessaudit.TraceFetch(ctx, u)
			} else {
				accessaudit.Record(ctx, accessaudit.Event{Source: "webfetch_trace", Outcome: "tool_attempt", Tool: "WebFetch", Method: "GET", URL: in.URL})
			}
		}
	}
	return f.CoreTool.Call(ctx, input, tc)
}
