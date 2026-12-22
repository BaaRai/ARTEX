package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	replayToolName         = "traffic_replay"
	maxReplayAliases       = 64
	maxReplayURLBytes      = 8192
	maxReplayHeaders       = 128
	maxReplayHeaderBytes   = 16 << 10
	maxReplayBodyBytes     = 1 << 20
	maxReplaySubstitutions = 32
	maxReplayResponseBytes = 8 << 20
	maxReplayInputBytes    = 12 << 20
	maxReplayNameBytes     = 256
	maxReplayTimeoutMS     = 120000
)

var (
	replayAliasPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	replayHeaderNewlineToSpace = strings.NewReplacer("\r", " ", "\n", " ")
)

type replaySubstitution struct {
	Old        string `json:"old"`
	New        string `json:"new"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

type replayInput struct {
	BaseExchangeID    string               `json:"base_exchange_id"`
	Actor             string               `json:"actor"`
	Session           string               `json:"session"`
	Method            string               `json:"method"`
	URL               string               `json:"url"`
	Headers           []replayHeader       `json:"headers"`
	RemoveHeaders     []string             `json:"remove_headers"`
	Body              *string              `json:"body"`
	BodySubstitutions []replaySubstitution `json:"body_substitutions"`
	CookieContinuity  bool                 `json:"cookie_continuity"`
	CookieNames       []string             `json:"cookie_names"`
	TimeoutMS         int                  `json:"timeout_ms"`
}

func trafficReplaySchema() map[string]any {
	headerItems := objSchema(map[string]any{
		"name":  strParam("HTTP field name"),
		"value": strParam("HTTP field value"),
	}, "name", "value")
	return objSchema(map[string]any{
		"base_exchange_id": strParam("Optional exchange ID returned by a previous traffic_replay call in this exact task/conversation, actor and session. Unattributed traffic IDs are rejected."),
		"actor":            strParam("Explicit actor alias (required, max 64 ASCII alias characters). Never a credential or an inferred identity."),
		"session":          strParam("Explicit session alias (required). State is isolated by task/conversation + actor + session + cookie host."),
		"method":           strParam("HTTP method. With a template, replaces its method; otherwise defaults to GET."),
		"url":              strParam("Absolute HTTP(S) URL. Required without a template. With a template, only the same scheme/host/effective port is accepted; path and query may change."),
		"headers": map[string]any{"type": "array", "maxItems": maxReplayHeaders, "items": headerItems,
			"description": "Ordered fields. Without a template these are the full fields; with one, each named field replaces all of its original occurrences at the first occurrence. Repeated entries and all unselected duplicate fields are preserved."},
		"remove_headers": map[string]any{"type": "array", "maxItems": maxReplayHeaders, "items": map[string]any{"type": "string"},
			"description": "Case-insensitive field names to remove before header replacement. Host, Content-Length, Transfer-Encoding, Connection, Trailer and Upgrade cannot be overridden."},
		"body": strParam("Full replacement request body (may be empty). Mutually exclusive with body_substitutions. Without either, template body bytes are unchanged."),
		"body_substitutions": map[string]any{"type": "array", "maxItems": maxReplaySubstitutions, "items": objSchema(map[string]any{
			"old":         strParam("Non-empty exact byte string to find; every substitution must match"),
			"new":         strParam("Replacement string"),
			"replace_all": map[string]any{"type": "boolean", "description": "Replace every occurrence instead of exactly one (default false)"},
		}, "old", "new"), "description": "Narrow literal request-body substitutions, applied in order. Use for an explicitly selected CSRF/token/body value; no response inference is performed."},
		"cookie_continuity": map[string]any{"type": "boolean", "description": "Enable the narrow selected-cookie path. Requires cookie_names; redirects are returned rather than followed."},
		"cookie_names": map[string]any{"type": "array", "maxItems": 32, "items": map[string]any{"type": "string"},
			"description": "Exact cookie names eligible for host-scoped Set-Cookie capture and later selected Cookie replacement. Unlisted cookies are never captured or inferred."},
		"timeout_ms": map[string]any{"type": "integer", "minimum": 1, "maximum": maxReplayTimeoutMS, "description": "Network timeout after target authorization, default 30000 ms."},
	}, "actor", "session")
}

func buildTrafficReplayTool(run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: replayToolName,
		Description: "Replay an authenticated HTTP request as an explicit actor/session, or create a replayable template from method/url/headers/body. Every successful exchange is recorded and returns a new base_exchange_id; templates and cookies are process-local and bounded. " +
			"Unmodified request-body bytes and duplicate field values are preserved by this buffered HTTP mode (not arbitrary raw TCP/chunk framing). Template origin is immutable and redirects are returned, never followed. " +
			"Only named cookie_continuity values are captured from response Set-Cookie and reused for the exact host. Results contain redacted metadata only: use traffic_get on the returned ID to inspect the recorded response. The existing target gate, pinned dialing, TLS, egress pacing, interception and audit controls all apply.",
		Schema: trafficReplaySchema(),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in, tc)
		},
	})
}

func trafficReplayToolMeta() actool.CoreTool {
	return buildTrafficReplayTool(func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Errorf("traffic replay runtime is unavailable"), nil
	})
}

func (s *Server) trafficReplayTool() actool.CoreTool {
	return buildTrafficReplayTool(func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		return s.runTrafficReplay(ctx, in, tc), nil
	})
}

func replayOwnerFromContext(ctx context.Context) (replayOwner, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID > 0 {
		return replayOwner{TaskID: ri.TaskID}, nil
	}
	if sessionID := strings.TrimSpace(ri.SessionID); sessionID != "" {
		// ChatAgent uses conv-<numeric id>; cleanup supplies the numeric id.
		if after, ok := strings.CutPrefix(sessionID, "conv-"); ok && after != "" {
			sessionID = after
		}
		return replayOwner{ConversationID: sessionID}, nil
	}
	return replayOwner{}, fmt.Errorf("traffic_replay requires task or conversation attribution")
}

func (s *Server) runTrafficReplay(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) actool.Result {
	if s == nil || s.m == nil || s.m.traffic == nil {
		return actool.Errorf("traffic replay store is unavailable")
	}
	if len(raw) > maxReplayInputBytes {
		return actool.Errorf("traffic_replay input exceeds the 12 MiB cap")
	}
	var in replayInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("invalid traffic_replay input: " + err.Error())
	}
	owner, err := replayOwnerFromContext(ctx)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	if err := validateReplayAlias("actor", in.Actor); err != nil {
		return actool.Errorf(err.Error())
	}
	if err := validateReplayAlias("session", in.Session); err != nil {
		return actool.Errorf(err.Error())
	}
	in.Actor, in.Session = strings.TrimSpace(in.Actor), strings.TrimSpace(in.Session)
	selected, err := replaySelectedCookies(in)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	req, isTemplate, err := s.replayRequest(owner, in)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	u, err := parseReplayURL(req.URL)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	// Choose the configured global egress proxy and the sandbox policy once for
	// this call. The global proxy is an upstream hop, not a tool-owned proxy, so
	// target authorization remains name-only behind it.
	toolProxy := httpToolProxy{url: proxyURLString(s.m.GlobalProxy())}
	var policyFn func(context.Context) *sandbox.EgressPolicy
	if agent.SandboxRequired() {
		policyFn = func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := agent.SandboxRunInfoFromContext(callCtx); ok {
				return agent.SandboxEgressPolicy(callCtx)
			}
			return agent.SandboxEgressPolicy(ctx)
		}
		policy := policyFn(ctx)
		if policy == nil {
			return actool.Errorf("sandbox traffic replay blocked: missing task egress policy")
		}
		if err := policy.CheckURL(ctx, u.String()); err != nil {
			return actool.Errorf("sandbox traffic replay blocked: " + err.Error())
		}
	}
	// The retained template contains only deliberate header edits. Cookies
	// selected for one send are added after authorization and queue waits below.
	recorded := cloneReplayRequest(req)
	if err := validateReplayRequest(req); err != nil {
		return actool.Errorf(err.Error())
	}
	// Authorize the exact final origin before starting the network timeout and
	// before touching any transport. Template overrides cannot change this origin.
	if decision := intercept.GateRenderedURL(ctx, replayToolName, u.String()); decision.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(decision))
	}
	if err := intercept.CheckStatefulTool(ctx, replayToolName, nil, u.String(), req.Method); err != nil {
		return actool.Errorf(err.Error())
	}
	registry := s.m.replaySessions()
	reservation, err := registry.reserve(owner, in.Actor, in.Session)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	timeout := in.TimeoutMS
	if timeout == 0 {
		timeout = 30000
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	release, err := registry.acquire(runCtx)
	if err != nil {
		return actool.Errorf("replay concurrency wait ended before send")
	}
	defer release()
	if in.CookieContinuity {
		// Eligibility is sampled at send time: a queue wait may expire or replace
		// a selected cookie after the request template has been authorized.
		storedCookies, err := registry.cookiesFor(owner, in.Actor, in.Session, reservation, u, selected, time.Now())
		if err != nil {
			return actool.Errorf("replay cookie selection ended before send: " + err.Error())
		}
		req.Headers = applyReplayCookies(req.Headers, storedCookies)
		if err := validateReplayRequest(req); err != nil {
			return actool.Errorf(err.Error())
		}
	}
	httpReq, err := http.NewRequestWithContext(runCtx, req.Method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return actool.Errorf("could not construct replay request")
	}
	for _, h := range req.Headers {
		// Add canonicalizes special fields consistently with net/http while
		// retaining every occurrence and its ordered value list.
		httpReq.Header.Add(h.Name, h.Value)
	}
	if !hasReplayHeader(req.Headers, "User-Agent") {
		if intercept.ApplyAssessmentUserAgent(httpReq) {
			// Keep the selected assessment identity in the retained template. An
			// explicit field above still wins; evidence uses the effective request.
			header := replayHeader{Name: "User-Agent", Value: httpReq.Header.Get("User-Agent")}
			req.Headers = append(req.Headers, header)
			recorded.Headers = append(recorded.Headers, header)
		} else {
			// A present-but-empty field suppresses net/http's synthetic default
			// without inventing a header in either the request or its evidence copy.
			httpReq.Header["User-Agent"] = []string{""}
		}
	}
	// Replay never follows a redirect. Return the original response directly,
	// without authorizing an unused Location that is often deliberately outside
	// scope (for example SSO or an open-redirect proof). Initial URL and dial
	// policy checks above and below still govern every connection actually made.
	client := &http.Client{Timeout: time.Duration(timeout) * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	tr, _ := s.httpToolTransport(ctx, replayToolName, toolProxy)
	if httpToolTransportHook != nil {
		httpToolTransportHook()
	}
	if policyFn != nil {
		// Like custom HTTP tools, only the registered recording proxy can be a
		// specially pinned hop. Every direct or other proxy connection is checked.
		tr = sandboxHTTPTransportVia(tr, policyFn, agent.SandboxProxyHop(toolProxy.url), nil)
	}
	var base http.RoundTripper = http.DefaultTransport
	if tr != nil {
		base = tr
	}
	if transport, ok := base.(*http.Transport); ok {
		// Evidence must contain the response bytes actually sent by the origin,
		// not transparently synthesized Accept-Encoding or decompressed content.
		clone := transport.Clone()
		clone.DisableCompression = true
		defer clone.CloseIdleConnections()
		base = clone
	}
	client.Transport = egress.Current().TransportUncached(replayToolName, base)
	resp, err := client.Do(httpReq)
	if err != nil {
		return actool.Errorf("replay request failed: " + redactReplayError(err, u))
	}
	defer resp.Body.Close()
	intercept.RecordStatefulReadOnly(ctx, replayToolName, nil, u.String(), req.Method)
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponseBytes+1))
	if readErr != nil {
		return actool.Errorf("replay response could not be read")
	}
	truncated := len(respBody) > maxReplayResponseBytes
	if truncated {
		respBody = respBody[:maxReplayResponseBytes]
	}
	respLen := len(respBody)
	if resp.ContentLength > int64(respLen) {
		respLen = int(resp.ContentLength)
	}
	recorded.URL = u.String()
	evidenceReq := resp.Request
	if evidenceReq == nil {
		evidenceReq = httpReq
	}
	exchangeID := ""
	recording := "task"
	if owner.TaskID > 0 {
		// The authorized request has already completed. Retain its task-scoped
		// evidence even if the process-local owner was cleaned while it ran; the
		// generation checks below still reject stale template/cookie writes.
		exchangeID, err = s.m.traffic.RecordReplay(traffic.ReplayExchange{
			TaskID: owner.TaskID, Method: req.Method, URL: u.String(), Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"),
			ReqHead: replayRequestHead(evidenceReq, len(req.Body)), RespHead: replayResponseHead(resp),
			Request: req.Body, Response: respBody, RequestLen: len(req.Body), ResponseLen: respLen,
		})
		if err != nil {
			return actool.Errorf("replay completed but evidence recording failed")
		}
	} else {
		// Conversation-only replay has no authoritative task owner. Keep its
		// template process-local instead of retaining authenticated traffic with
		// no task scope or deletion lifecycle.
		exchangeID = registry.newEphemeralTemplateID()
		recording = "ephemeral_conversation"
	}
	if err := registry.storeTemplate(exchangeID, owner, in.Actor, in.Session, reservation, recorded); err != nil {
		return actool.Errorf("replay was recorded, but its ephemeral template could not be retained: " + err.Error())
	}
	var updated []string
	dropped := 0
	if in.CookieContinuity {
		var err error
		updated, dropped, err = registry.storeCookies(owner, in.Actor, in.Session, reservation, u, selected, resp.Cookies(), time.Now())
		if err != nil {
			return actool.Errorf("replay was recorded, but its selected cookies could not be retained: " + err.Error())
		}
	}
	redaction := "Response bodies, credential values and cookie values are omitted. Use traffic_get with exchange_id for the ordinary evidence view."
	if owner.TaskID == 0 {
		redaction = "Response bodies, credential values and cookie values are omitted. Conversation-only replay evidence is not persisted; exchange_id is an ephemeral replay template reference."
	}
	result := map[string]any{
		"exchange_id":        exchangeID,
		"evidence_recording": recording,
		"status":             resp.StatusCode,
		"actor":              in.Actor,
		"session":            in.Session,
		"response_bytes":     respLen,
		"response_truncated": truncated,
		"template":           isTemplate,
		"redaction":          redaction,
	}
	if in.CookieContinuity {
		result["cookies_updated"] = updated
		result["cookies_dropped"] = dropped
	}
	b, _ := json.Marshal(result)
	return actool.Text(actool.Capture(tc, string(b)))
}

func validateReplayAlias(kind, value string) error {
	if len(value) > maxReplayAliases || !replayAliasPattern.MatchString(value) {
		return fmt.Errorf("%s must be an explicit non-empty ASCII alias of at most 64 characters", kind)
	}
	return nil
}

func replaySelectedCookies(in replayInput) (map[string]bool, error) {
	selected := map[string]bool{}
	if !in.CookieContinuity && len(in.CookieNames) > 0 {
		return nil, fmt.Errorf("cookie_names requires cookie_continuity=true")
	}
	if in.CookieContinuity && len(in.CookieNames) == 0 {
		return nil, fmt.Errorf("cookie_continuity requires at least one explicit cookie name")
	}
	if len(in.CookieNames) > 32 {
		return nil, fmt.Errorf("too many selected cookies")
	}
	for _, name := range in.CookieNames {
		if !validReplayToken(name) || name == "" {
			return nil, fmt.Errorf("invalid selected cookie name")
		}
		selected[name] = true
	}
	if in.CookieContinuity {
		for _, name := range in.RemoveHeaders {
			if strings.EqualFold(name, "Cookie") {
				return nil, fmt.Errorf("Cookie cannot be removed while selected-cookie continuity is enabled")
			}
		}
	}
	return selected, nil
}

func (s *Server) replayRequest(owner replayOwner, in replayInput) (replayRequest, bool, error) {
	if len(in.Headers) > maxReplayHeaders || len(in.RemoveHeaders) > maxReplayHeaders {
		return replayRequest{}, false, fmt.Errorf("too many replay headers")
	}
	if len(in.BodySubstitutions) > maxReplaySubstitutions {
		return replayRequest{}, false, fmt.Errorf("too many body substitutions")
	}
	if in.Body != nil && len(in.BodySubstitutions) > 0 {
		return replayRequest{}, false, fmt.Errorf("body and body_substitutions are mutually exclusive")
	}
	if in.TimeoutMS < 0 || in.TimeoutMS > maxReplayTimeoutMS {
		return replayRequest{}, false, fmt.Errorf("timeout_ms must be between 1 and 120000")
	}
	var req replayRequest
	if len(in.BaseExchangeID) > maxReplayNameBytes {
		return replayRequest{}, false, fmt.Errorf("base exchange ID is too long")
	}
	isTemplate := strings.TrimSpace(in.BaseExchangeID) != ""
	if isTemplate {
		base, ok := s.m.replaySessions().template(owner, in.Actor, in.Session, strings.TrimSpace(in.BaseExchangeID))
		if !ok {
			return replayRequest{}, false, fmt.Errorf("base exchange is not available to this task/conversation, actor and session")
		}
		req = base
		var err error
		req.Headers, err = removeReplayHeaders(req.Headers, in.RemoveHeaders)
		if err != nil {
			return replayRequest{}, false, err
		}
		req.Headers, err = replaceReplayHeaders(req.Headers, in.Headers)
		if err != nil {
			return replayRequest{}, false, err
		}
	} else {
		if strings.TrimSpace(in.URL) == "" {
			return replayRequest{}, false, fmt.Errorf("url is required without a base exchange")
		}
		req = replayRequest{URL: in.URL, Method: "GET", Headers: append([]replayHeader(nil), in.Headers...)}
	}
	if strings.TrimSpace(in.Method) != "" {
		req.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	}
	if strings.TrimSpace(in.URL) != "" {
		if isTemplate {
			oldURL, oldErr := parseReplayURL(req.URL)
			newURL, newErr := parseReplayURL(in.URL)
			if oldErr != nil || newErr != nil || !sameReplayOrigin(oldURL, newURL) {
				return replayRequest{}, false, fmt.Errorf("a template URL override must retain its scheme, host and effective port")
			}
		}
		req.URL = in.URL
	}
	if !isTemplate {
		var err error
		req.Headers, err = removeReplayHeaders(req.Headers, in.RemoveHeaders)
		if err != nil {
			return replayRequest{}, false, err
		}
	}
	if in.Body != nil {
		req.Body = []byte(*in.Body)
	}
	if len(req.Body) > maxReplayBodyBytes {
		return replayRequest{}, false, fmt.Errorf("request body exceeds the 1 MiB replay cap")
	}
	for _, sub := range in.BodySubstitutions {
		if sub.Old == "" {
			return replayRequest{}, false, fmt.Errorf("body substitution old value cannot be empty")
		}
		old, replacement := []byte(sub.Old), []byte(sub.New)
		count := bytes.Count(req.Body, old)
		if count == 0 || (!sub.ReplaceAll && count != 1) {
			return replayRequest{}, false, fmt.Errorf("each body substitution must match exactly once unless replace_all is true")
		}
		n := 1
		if sub.ReplaceAll {
			n = -1
			growth := len(replacement) - len(old)
			// Check the projected size before bytes.Replace allocates. Sequential
			// replace-all operations must not bypass the request cap temporarily.
			if growth > 0 && count > (maxReplayBodyBytes-len(req.Body))/growth {
				return replayRequest{}, false, fmt.Errorf("body substitution exceeds the 1 MiB replay cap")
			}
		} else if len(replacement) > maxReplayBodyBytes-(len(req.Body)-len(old)) {
			return replayRequest{}, false, fmt.Errorf("body substitution exceeds the 1 MiB replay cap")
		}
		req.Body = bytes.Replace(req.Body, old, replacement, n)
	}
	if len(req.Body) > maxReplayBodyBytes {
		return replayRequest{}, false, fmt.Errorf("request body exceeds the 1 MiB replay cap")
	}
	return req, isTemplate, nil
}

func parseReplayURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > maxReplayURLBytes {
		return nil, fmt.Errorf("replay URL is empty or too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("replay URL must be an absolute HTTP(S) URL without userinfo or fragment")
	}
	return u, nil
}

func sameReplayOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(strings.TrimSuffix(a.Hostname(), "."), strings.TrimSuffix(b.Hostname(), ".")) && replayPort(a) == replayPort(b)
}

func replayPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func validReplayToken(s string) bool {
	if s == "" || len(s) > maxReplayNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func validReplayHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' || s[i] == 0 || s[i] == 0x7f || (s[i] < 0x20 && s[i] != '\t') {
			return false
		}
	}
	return true
}

func immutableReplayHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection", "trailer", "proxy-connection", "upgrade":
		return true
	default:
		return false
	}
}

func validateReplayRequest(req replayRequest) error {
	if !validReplayToken(req.Method) {
		return fmt.Errorf("invalid HTTP method")
	}
	if len(req.Body) > maxReplayBodyBytes || len(req.Headers) > maxReplayHeaders {
		return fmt.Errorf("request exceeds replay headers/body caps")
	}
	for _, h := range req.Headers {
		if !validReplayToken(h.Name) || immutableReplayHeader(h.Name) {
			return fmt.Errorf("header %q is invalid or managed by the replay transport", h.Name)
		}
		if len(h.Value) > maxReplayHeaderBytes || !validReplayHeaderValue(h.Value) {
			return fmt.Errorf("header %q has an invalid or oversized value", h.Name)
		}
	}
	return nil
}

func removeReplayHeaders(headers []replayHeader, names []string) ([]replayHeader, error) {
	remove := map[string]bool{}
	for _, name := range names {
		if !validReplayToken(name) || immutableReplayHeader(name) {
			return nil, fmt.Errorf("invalid or immutable header removal")
		}
		remove[strings.ToLower(name)] = true
	}
	if len(remove) == 0 {
		return headers, nil
	}
	out := make([]replayHeader, 0, len(headers))
	for _, h := range headers {
		if !remove[strings.ToLower(h.Name)] {
			out = append(out, h)
		}
	}
	return out, nil
}

func replaceReplayHeaders(base, replacements []replayHeader) ([]replayHeader, error) {
	groups := map[string][]replayHeader{}
	seenBase := map[string]bool{}
	order := []string{}
	for _, h := range replacements {
		name := strings.ToLower(h.Name)
		if _, ok := groups[name]; !ok {
			order = append(order, name)
		}
		groups[name] = append(groups[name], h)
	}
	out := make([]replayHeader, 0, len(base)+len(replacements))
	for _, h := range base {
		name := strings.ToLower(h.Name)
		group, replacing := groups[name]
		if !replacing {
			out = append(out, h)
			continue
		}
		if !seenBase[name] {
			out = append(out, group...)
			seenBase[name] = true
		}
	}
	for _, name := range order {
		if !seenBase[name] {
			out = append(out, groups[name]...)
			seenBase[name] = true
		}
	}
	if len(out) > maxReplayHeaders {
		return nil, fmt.Errorf("header replacement exceeds the replay header cap")
	}
	return out, nil
}

func applyReplayCookies(headers []replayHeader, cookies map[string]replayCookie) []replayHeader {
	if len(cookies) == 0 {
		return headers
	}
	out := make([]replayHeader, 0, len(headers)+1)
	inserted := map[string]bool{}
	firstCookie := -1
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "Cookie") {
			out = append(out, h)
			continue
		}
		pairs := strings.Split(h.Value, ";")
		kept := make([]string, 0, len(pairs))
		changed, removeLeadingSeparator := false, false
		for i, pair := range pairs {
			trimmed := strings.TrimSpace(pair)
			name, _, ok := strings.Cut(trimmed, "=")
			cookie, selected := cookies[name]
			if !ok || !selected {
				kept = append(kept, pair)
				continue
			}
			changed = true
			if inserted[name] {
				removeLeadingSeparator = removeLeadingSeparator || (i == 0)
				continue
			}
			// Preserve whitespace around the selected field and every byte of all
			// unselected pairs. Continuity changes only the selected name's value.
			leading := pair[:len(pair)-len(strings.TrimLeft(pair, " \t"))]
			trailing := pair[len(strings.TrimRight(pair, " \t")):]
			kept = append(kept, leading+cookie.Name+"="+cookie.Value+trailing)
			inserted[name] = true
		}
		if !changed {
			out = append(out, h) // no selected value: preserve the entire occurrence
		} else {
			value := strings.Join(kept, ";")
			if removeLeadingSeparator {
				value = strings.TrimPrefix(value, ";")
			}
			if value != "" {
				out = append(out, replayHeader{Name: h.Name, Value: value})
			}
		}
		if firstCookie < 0 && len(out) > 0 && strings.EqualFold(out[len(out)-1].Name, "Cookie") {
			firstCookie = len(out) - 1
		}
	}
	names := make([]string, 0, len(cookies))
	for name := range cookies {
		if !inserted[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		pairs := make([]string, 0, len(names))
		for _, name := range names {
			pairs = append(pairs, name+"="+cookies[name].Value)
		}
		addition := strings.Join(pairs, "; ")
		if firstCookie >= 0 {
			if out[firstCookie].Value == "" {
				out[firstCookie].Value = addition
			} else {
				out[firstCookie].Value += "; " + addition
			}
		} else {
			out = append(out, replayHeader{Name: "Cookie", Value: addition})
		}
	}
	return out
}

func hasReplayHeader(headers []replayHeader, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func replayRequestHead(req *http.Request, bodyLen int) string {
	var b strings.Builder
	uri := req.URL.RequestURI()
	if uri == "" {
		uri = "/"
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", req.Method, uri)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	fmt.Fprintf(&b, "Host: %s\n", host)
	keys := make([]string, 0, len(req.Header))
	for key := range req.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := req.Header.Values(key)
		if strings.EqualFold(key, "User-Agent") {
			// Request.Write handles User-Agent separately from the general header
			// map: Header.Get selects only its first value, and a present empty
			// value suppresses the synthetic default without emitting a field.
			if len(values) == 0 || values[0] == "" {
				continue
			}
			values = values[:1]
		}
		for _, value := range values {
			// Match net/http's field-value serialization. Replay validation already
			// rejects newlines; the replacements also cover configured identity values.
			value = replayHeaderNewlineToSpace.Replace(value)
			fmt.Fprintf(&b, "%s: %s\n", key, textproto.TrimString(value))
		}
	}
	fmt.Fprintf(&b, "Content-Length: %s\n", strconv.Itoa(bodyLen))
	return b.String()
}

func replayResponseHead(resp *http.Response) string {
	var b strings.Builder
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	fmt.Fprintf(&b, "%s %s\n", proto, resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for key := range resp.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range resp.Header.Values(key) {
			fmt.Fprintf(&b, "%s: %s\n", key, value)
		}
	}
	return b.String()
}

func redactReplayError(err error, u *url.URL) string {
	if err == nil {
		return "request failed"
	}
	msg := err.Error()
	if u != nil {
		safe := u.Scheme + "://" + u.Host
		msg = strings.ReplaceAll(msg, u.String(), safe)
		for _, values := range u.Query() {
			for _, value := range values {
				if value != "" {
					msg = strings.ReplaceAll(msg, value, "[redacted]")
				}
			}
		}
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 512 {
		msg = msg[:512] + "…"
	}
	return msg
}
