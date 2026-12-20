package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// WireRecorder stores a raw HTTP exchange in the task traffic store.
type WireRecorder interface {
	RecordWireExchange(traffic.WireExchange) (string, error)
}

// wireTransportErrorRecorder is implemented by recorders that want to observe
// task-attributed transport failures which produced no HTTP response.
type wireTransportErrorRecorder interface {
	ObserveTransportError(taskID, method, rawURL string)
}

func wireRequestMethod(req wire.RawHTTPRequest) string {
	if len(req.RawWire) > 0 {
		if m := rawWireMethodFromHead(req.RawWire); m != "" {
			return m
		}
	}
	if m := strings.TrimSpace(req.Method); m != "" {
		return m
	}
	return "GET"
}

func notifyWireTransportError(ctx context.Context, req wire.RawHTTPRequest) {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return
	}
	obs, ok := rec.(wireTransportErrorRecorder)
	if !ok {
		return
	}
	rawURL := req.URL
	if head, _, _, err := req.BuildRequest(); err == nil {
		rawURL = recordingWireURL(req, head)
	}
	obs.ObserveTransportError(wireTaskID(ctx), wireRequestMethod(req), rawURL)
}

// withWireTools adds RawHTTP and RaceHTTP to an agent's tool list when a task
// traffic recorder is attached to the run. Like WebFetch they are execution
// tools, not domain tools, so they are assembled per run instead of living in
// the domain tool catalog.
func withWireTools(ctx context.Context, tsx *ToolSet, tools []actool.CoreTool) []actool.CoreTool {
	if WireRecorderFrom(ctx) == nil {
		return tools
	}
	return append(tools, tsx.rawHTTPTool(), tsx.raceHTTPTool())
}

type wireRecorderKey struct{}
type wireUpstreamProxyKey struct{}
type wireRuntimeKey struct{}

// WireRuntime resolves the live recorder and global proxy for wire-enabled runs.
// Returning nil from Recorder revokes wire tools when capture is switched off.
type WireRuntime interface {
	Recorder() WireRecorder
	UpstreamProxy() string
}

// WithWireRuntime attaches a live runtime resolver to ctx.
func WithWireRuntime(ctx context.Context, rt WireRuntime) context.Context {
	return context.WithValue(ctx, wireRuntimeKey{}, rt)
}

func wireRuntimeFrom(ctx context.Context) WireRuntime {
	rt, _ := ctx.Value(wireRuntimeKey{}).(WireRuntime)
	return rt
}

// WithWireRecorder attaches the task traffic store to a run context.
func WithWireRecorder(ctx context.Context, r WireRecorder) context.Context {
	return context.WithValue(ctx, wireRecorderKey{}, r)
}

// WireRecorderFrom returns the traffic recorder attached to ctx, if any.
func WireRecorderFrom(ctx context.Context) WireRecorder {
	if rt := wireRuntimeFrom(ctx); rt != nil {
		return rt.Recorder()
	}
	r, _ := ctx.Value(wireRecorderKey{}).(WireRecorder)
	return r
}

// WithWireUpstreamProxy records the operator's global egress proxy for wire
// tools. Empty means direct connection to the validated target address.
func WithWireUpstreamProxy(ctx context.Context, proxy string) context.Context {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return ctx
	}
	return context.WithValue(ctx, wireUpstreamProxyKey{}, proxy)
}

// WireUpstreamProxyFrom returns the global egress proxy configured for ctx.
func WireUpstreamProxyFrom(ctx context.Context) string {
	if rt := wireRuntimeFrom(ctx); rt != nil {
		return strings.TrimSpace(rt.UpstreamProxy())
	}
	p, _ := ctx.Value(wireUpstreamProxyKey{}).(string)
	return strings.TrimSpace(p)
}

type rawHTTPInput struct {
	Method                string         `json:"method"`
	URL                   string         `json:"url"`
	Headers               []wire.Header  `json:"headers"`
	Body                  string         `json:"body"`
	TLSServerName         string         `json:"tls_server_name"`
	TimeoutMS             int            `json:"timeout_ms"`
	RawWire               string         `json:"raw_wire"`
	AllowAmbiguousFraming *bool          `json:"allow_ambiguous_framing"`
	Requests              []rawHTTPInput `json:"requests"`
}

func (in rawHTTPInput) toRequest() wire.RawHTTPRequest {
	allowAmbiguous := true
	if in.AllowAmbiguousFraming != nil {
		allowAmbiguous = *in.AllowAmbiguousFraming
	}
	return wire.RawHTTPRequest{
		Method: in.Method, URL: in.URL, Headers: in.Headers, Body: []byte(in.Body),
		TLSServerName: in.TLSServerName, TimeoutMS: in.TimeoutMS,
		RawWire:               []byte(in.RawWire),
		AllowAmbiguousFraming: allowAmbiguous,
	}
}

const rawWireSchemaDescription = "exact raw HTTP/1.1 request bytes sent verbatim instead of the assembled method/headers/body (url still selects and authorizes the connected host:port). Use for ambiguous Content-Length/Transfer-Encoding framing, duplicate Content-Length, Content-Length different from body length, obfuscated header bytes (tab, \\u000b, \\u000c, spaces before ':') and custom line endings. The raw bytes are never rejected or rewritten for framing."

const allowAmbiguousFramingDescription = "default true: do not reject or rewrite ambiguous structured framing (Content-Length + Transfer-Encoding, duplicate Content-Length, Content-Length different from body length) and preserve whitespace/control obfuscation bytes around header names; set false for strict token validation."

type raceHTTPInput struct {
	Requests []rawHTTPInput `json:"requests"`
	Single   *rawHTTPInput  `json:"single"`
	Count    int            `json:"count"`
	Mode     string         `json:"mode"`
}

func rawHTTPInputProperties() map[string]any {
	return map[string]any{
		"method": map[string]any{"type": "string", "description": "HTTP method (default GET; ignored when raw_wire is set)"},
		"url":    map[string]any{"type": "string", "description": "absolute http:// or https:// URL; selects and authorizes the connected host:port even when raw_wire is set"},
		"headers": map[string]any{
			"type":        "array",
			"description": "ordered raw header lines; casing, order and duplicates are preserved",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":  map[string]any{"type": "string"},
					"value": map[string]any{"type": "string"},
				},
				"required": []any{"name", "value"},
			},
		},
		"body":                    map[string]any{"type": "string", "description": "raw request body bytes as text"},
		"tls_server_name":         map[string]any{"type": "string", "description": "optional TLS SNI override"},
		"timeout_ms":              map[string]any{"type": "integer", "description": "per-request timeout in milliseconds (default 5000)"},
		"raw_wire":                map[string]any{"type": "string", "description": rawWireSchemaDescription},
		"allow_ambiguous_framing": map[string]any{"type": "boolean", "description": allowAmbiguousFramingDescription},
	}
}

func rawHTTPInputSchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": rawHTTPInputProperties(),
		"required":   []any{"url"},
	}
}

func wireTaskID(ctx context.Context) string {
	if info, ok := SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID)
	}
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		return strconv.FormatInt(ri.TaskID, 10)
	}
	return ""
}

func validateWireRequests(ctx context.Context, toolName string, reqs []wire.RawHTTPRequest) error {
	for i, req := range reqs {
		if strings.TrimSpace(req.URL) == "" {
			return fmt.Errorf("request %d: url is required", i)
		}
		if res := intercept.GateRenderedURL(ctx, toolName, req.URL); res.Code != "" {
			return errors.New(guard.TargetBlockMessage(res))
		}
		pol := SandboxEgressPolicy(ctx)
		if pol == nil {
			return fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName)
		}
		if err := pol.CheckURL(ctx, req.URL); err != nil {
			return fmt.Errorf("sandbox %s blocked: %w", toolName, err)
		}
	}
	return nil
}

func wirePolicyDial(ctx context.Context, toolName string) wire.DialContext {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	return func(dctx context.Context, network, addr string) (net.Conn, error) {
		gateDial := intercept.PinnedDialer(toolName, scoped)
		if proxy := WireUpstreamProxyFrom(dctx); proxy != "" {
			open, err := traffic.ProxyDialer(proxy)
			if err != nil {
				return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: invalid global egress proxy", toolName))
			}
			// The operator's Global Proxy is the route for target traffic.
			// Resolve and pin the target first, then open that exact address
			// through the proxy so the proxy never resolves the name itself.
			gateDial = intercept.PinnedDialerVia(toolName, scoped, open)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, wire.WrapLocalError(fmt.Errorf("invalid target %q: %w", addr, err))
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, wire.WrapLocalError(fmt.Errorf("invalid port %q", portStr))
		}
		pol := SandboxEgressPolicy(dctx)
		if pol == nil {
			pol = SandboxEgressPolicy(ctx)
		}
		if pol == nil {
			return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName))
		}
		pinned, err := pol.Check(dctx, host, port, strings.ToLower(toolName))
		if err != nil {
			return nil, wire.WrapLocalError(fmt.Errorf("sandbox %s blocked: %w", toolName, err))
		}
		dctx = intercept.WithSandboxIdentity(dctx, host, pinned)
		return gateDial(dctx, network, net.JoinHostPort(pinned.String(), strconv.Itoa(port)))
	}
}

func wireErrString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func rawWireMethodFromHead(head []byte) string {
	line := head
	for i, b := range head {
		if b == '\r' || b == '\n' {
			line = head[:i]
			break
		}
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// recordingWireURL keeps the recorded route aligned with the actual raw
// request target while the authorized URL supplies only scheme and host.
func recordingWireURL(req wire.RawHTTPRequest, head []byte) string {
	if len(req.RawWire) == 0 {
		return req.URL
	}
	line := head
	for i, b := range head {
		if b == '\r' || b == '\n' {
			line = head[:i]
			break
		}
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		return req.URL
	}
	target := fields[1]
	if !strings.HasPrefix(target, "/") {
		return req.URL
	}
	base, err := url.Parse(req.URL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return req.URL
	}
	ref, err := url.ParseRequestURI(target)
	if err != nil || ref.IsAbs() || ref.Host != "" {
		return req.URL
	}
	base.Path = ref.Path
	base.RawPath = ref.RawPath
	base.RawQuery = ref.RawQuery
	base.Fragment = ""
	return base.String()
}

func recordWireExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string) (string, error) {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return "", errors.New("wire recorder is not configured for this run")
	}
	head, body := res.RequestHead, res.RequestBody
	if len(head) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		head, body = h, b
	}
	method := ""
	if len(req.RawWire) > 0 && len(head) > 0 {
		method = rawWireMethodFromHead(head)
	}
	if method == "" {
		method = strings.TrimSpace(req.Method)
	}
	if method == "" {
		method = "GET"
	}
	wireErr := strings.TrimSpace(res.Error)
	if wireErr == "" {
		wireErr = strings.TrimSpace(failure)
	}
	if wireErr == "" && res.Truncated {
		wireErr = "response truncated"
	}
	incomplete := res.Truncated || wireErr != ""
	return rec.RecordWireExchange(traffic.WireExchange{
		TaskID:       wireTaskID(ctx),
		Method:       method,
		URL:          recordingWireURL(req, head),
		Status:       res.StatusCode,
		RequestHead:  append([]byte(nil), head...),
		RequestBody:  append([]byte(nil), body...),
		ResponseHead: append([]byte(nil), res.ResponseHead...),
		ResponseBody: append([]byte(nil), res.ResponseBody...),
		DurationMS:   res.DurationMS,
		Incomplete:   incomplete,
		Error:        wireErr,
	})
}

func (t *ToolSet) rawHTTPTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "RawHTTP",
		Description: "Send 1..4 raw HTTP/1.1 requests without net/http normalization: header order, casing, duplicates " +
			"(including duplicate Content-Length / Transfer-Encoding), ambiguous framing and exact body bytes are preserved. " +
			"Use raw_wire for exact request bytes: they are never rejected or rewritten for framing, duplicate Content-Length, " +
			"obfuscated header bytes (tab, \\u000b, \\u000c, spaces before ':') or custom line endings; url still selects and " +
			"authorizes the connected host:port, and the raw bytes may carry any Host header for vhost/smuggling tests. " +
			"Pass requests (1..4) to send a sequence back-to-back on one TCP/TLS connection (pipelining / keep-alive) and " +
			"read the responses in order from that socket; for response-queue desync or internal vhost routing, send an ambiguous/obfuscated framing carrier followed by a normal witness request on the same socket, independent of other clients' traffic. Otherwise one request is sent. Follows no redirects and never uses " +
			"the recording proxy; when the operator configured a Global Proxy, the validated target address is reached through " +
			"that proxy. Validates every target through the task egress policy and records each raw request/response in task " +
			"traffic; returns status/exchange_id/response for a single request or per-response summaries for a sequence.",
		Schema: func() map[string]any {
			props := rawHTTPInputProperties()
			props["requests"] = map[string]any{
				"type": "array", "minItems": 1, "maxItems": wire.MaxRawSequence,
				"description": "1..4 raw requests sent back-to-back on one TCP/TLS connection (all must share scheme://host:port); responses are read in order from that socket. Alternative to the top-level single-request fields.",
				"items":       rawHTTPInputSchema(),
			}
			return map[string]any{"type": "object", "properties": props}
		}(),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in rawHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RawHTTP input: " + err.Error()), nil
			}
			if len(in.Requests) > 0 {
				if strings.TrimSpace(in.URL) != "" || in.Method != "" || len(in.Headers) > 0 || in.Body != "" || in.RawWire != "" ||
					in.TimeoutMS != 0 || in.TLSServerName != "" || in.AllowAmbiguousFraming != nil {
					return actool.Errorf("RawHTTP: pass either requests or the top-level single-request fields, not both"), nil
				}
				if len(in.Requests) > wire.MaxRawSequence {
					return actool.Errorf(fmt.Sprintf("RawHTTP requests must contain 1..%d requests, got %d", wire.MaxRawSequence, len(in.Requests))), nil
				}
				reqs := make([]wire.RawHTTPRequest, 0, len(in.Requests))
				for _, r := range in.Requests {
					reqs = append(reqs, r.toRequest())
				}
				if err := validateWireRequests(ctx, "RawHTTP", reqs); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if WireRecorderFrom(ctx) == nil {
					return actool.Errorf("RawHTTP requires task traffic recording"), nil
				}
				if err := wire.ValidateRawSequence(reqs); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				// Lease acquisition happens only after input, shape, target,
				// egress and wire-sequence validation, so a rejected sequence
				// holds no lease.
				if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
				defer stopHeartbeat()
				check := func() error {
					return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
				}
				for i := range reqs {
					reqs[i].SendCheck = check
				}
				results, err := wire.DoRawHTTPSequence(ctx, reqs, wirePolicyDial(ctx, "RawHTTP"))
				if err != nil && len(results) == 0 {
					if !wire.IsLocalError(err) {
						notifyWireTransportError(ctx, reqs[0])
					}
					return actool.Errorf(err.Error()), nil
				}
				if err != nil {
					// Write failure on the shared connection: one transport
					// failure for the attempted target, not one per request.
					notifyWireTransportError(ctx, reqs[0])
				}
				summaries := make([]map[string]any, 0, len(results))
				exchangeIDs := make([]string, 0, len(results))
				incomplete := err != nil
				notifiedTransport := map[string]bool{}
				for i := range results {
					r := &results[i]
					failure := strings.TrimSpace(wireErrString(err))
					if failure == "" {
						failure = strings.TrimSpace(r.Error)
					}
					if err == nil && len(r.ResponseHead) == 0 && r.TransportError {
						key := wireRequestMethod(reqs[i]) + " " + reqs[i].URL
						if !notifiedTransport[key] {
							notifiedTransport[key] = true
							notifyWireTransportError(ctx, reqs[i])
						}
					}
					recErr := ""
					if len(r.ResponseHead) > 0 && r.StatusCode > 0 {
						id, rerr := recordWireExchange(ctx, reqs[i], *r, failure)
						if rerr != nil {
							recErr = rerr.Error()
							incomplete = true
						} else {
							r.ExchangeID = id
							exchangeIDs = append(exchangeIDs, id)
						}
					}
					if r.Error != "" || r.Truncated || recErr != "" {
						incomplete = true
					}
					sm := map[string]any{
						"index":       i,
						"status":      r.StatusCode,
						"status_line": r.StatusLine,
						"headers":     r.Headers,
						"body":        string(r.Body),
						"duration_ms": r.DurationMS,
						"truncated":   r.Truncated,
					}
					if r.RequestBytesSent > 0 {
						sm["request_bytes_sent"] = r.RequestBytesSent
					}
					if r.MaybeSent {
						sm["maybe_sent"] = true
					}
					if r.ExchangeID != "" {
						sm["exchange_id"] = r.ExchangeID
					}
					if r.Error != "" {
						sm["error"] = r.Error
					} else if failure != "" && len(r.ResponseHead) == 0 {
						sm["error"] = failure
					}
					if recErr != "" {
						sm["recording_error"] = recErr
					}
					summaries = append(summaries, sm)
				}
				out := map[string]any{
					"count":        len(results),
					"responses":    summaries,
					"exchange_ids": exchangeIDs,
				}
				if err != nil {
					out["error"] = err.Error()
				}
				b, _ := json.Marshal(out)
				if incomplete {
					return actool.Errorf(string(b)), nil
				}
				return actool.Text(string(b)), nil
			}
			req := in.toRequest()
			if err := validateWireRequests(ctx, "RawHTTP", []wire.RawHTTPRequest{req}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RawHTTP requires task traffic recording"), nil
			}
			if err := wire.ValidateRawSequence([]wire.RawHTTPRequest{req}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Lease acquisition happens only after input, target and egress
			// validation, so a rejected call never holds the host mutex lease.
			if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			req.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
			}
			res, err := wire.DoRawHTTP(ctx, req, wirePolicyDial(ctx, "RawHTTP"))
			if err != nil && len(res.RequestHead) == 0 {
				if res.TransportError {
					notifyWireTransportError(ctx, req)
				}
				return actool.Errorf(err.Error()), nil
			}
			failure := ""
			if err != nil {
				failure = err.Error()
			} else if res.Error != "" {
				failure = res.Error
			}
			if res.TransportError {
				notifyWireTransportError(ctx, req)
			}
			var id string
			var rerr error
			if len(res.ResponseHead) > 0 && res.StatusCode > 0 {
				id, rerr = recordWireExchange(ctx, req, res, failure)
				if rerr == nil {
					res.ExchangeID = id
				}
			}
			out := map[string]any{
				"status":      res.StatusCode,
				"status_line": res.StatusLine,
				"headers":     res.Headers,
				"body":        string(res.Body),
				"duration_ms": res.DurationMS,
				"truncated":   res.Truncated,
			}
			if res.RequestBytesSent > 0 {
				out["request_bytes_sent"] = res.RequestBytesSent
			}
			if res.MaybeSent {
				out["maybe_sent"] = true
			}
			if id != "" {
				out["exchange_id"] = id
			}
			if rerr != nil {
				out["recording_error"] = rerr.Error()
			}
			if err != nil {
				msg := err.Error()
				if res.Error != "" {
					msg = res.Error
				}
				out["error"] = msg
			}
			b, _ := json.Marshal(out)
			if err != nil || res.Truncated || res.Error != "" {
				// Keep the diagnostic JSON, but mark failed/incomplete reads
				// as errors so the post-tool baseline hook never credits a
				// host with a completed read that did not happen.
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func (t *ToolSet) raceHTTPTool() actool.CoreTool {
	raw := rawHTTPInputSchema()
	return actool.Build(actool.Spec{
		Name: "RaceHTTP",
		Description: "Release 2..32 raw HTTP requests together after shared setup. last_byte_h1 pre-connects one socket per " +
			"request (TCP_NODELAY + TLS), writes every byte except the last, waits at a barrier and sends the final byte of " +
			"all requests together; requests may target different endpoints/origins and may carry different Cookie/Authorization headers. " +
			"h2_single_packet sends all requests as HTTP/2 streams on one TLS/H2 connection, initial frames without END_STREAM and final END_STREAM frames in one write; " +
			"h2_single_packet requires one scheme://host:port and equal timeout_ms (raw_wire is accepted only in last_byte_h1 mode). " +
			"Use when a session, authentication, balance or authorization state is written and checked in non-atomic steps (TOCTOU/race), " +
			"or whenever concurrent requests must be released together: do NOT emulate a race with sequential curl or Python/Bash threads. " +
			"For a short asymmetric read/write race, use an asymmetric fan-out in one requests call (for example 1-3 mutating requests plus 10-20 concurrent reads on the same barrier, up to 32), and re-establish or verify a valid session between bursts when a write alters session state. " +
			"Example (same-session illustrative): {\"requests\":[{\"method\":\"GET\",\"url\":\"http://host:port/state\",\"headers\":[{\"name\":\"Cookie\",\"value\":\"session=...\"}]},{\"method\":\"POST\",\"url\":\"http://host:port/action\",\"headers\":[{\"name\":\"Cookie\",\"value\":\"session=...\"}],\"body\":\"...\"}],\"mode\":\"last_byte_h1\"}. " +
			"Follows no redirects, never uses the " +
			"recording proxy; when the operator configured a Global Proxy, the validated target addresses are reached through " +
			"that proxy. Validates every request through the task egress policy, records each exchange in task traffic and " +
			"returns a compact status/header/time summary.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"requests": map[string]any{
					"type": "array", "minItems": 2, "maxItems": 32,
					"description": "2..32 distinct raw requests released on one barrier",
					"items":       raw,
				},
				"single": map[string]any{
					"type":        "object",
					"description": "one raw request copied count times",
					"properties":  raw["properties"],
					"required":    raw["required"],
				},
				"count": map[string]any{"type": "integer", "minimum": 2, "maximum": 32, "description": "number of identical requests when single is used"},
				"mode": map[string]any{
					"type": "string", "enum": []any{wire.ModeLastByteH1, wire.ModeH2SinglePacket},
					"description": "synchronization mode (default last_byte_h1)",
				},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in raceHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RaceHTTP input: " + err.Error()), nil
			}
			rr := wire.RaceHTTPRequest{Count: in.Count, Mode: in.Mode}
			for _, r := range in.Requests {
				rr.Requests = append(rr.Requests, r.toRequest())
			}
			if in.Single != nil {
				s := in.Single.toRequest()
				rr.Single = &s
			}
			reqs, err := wire.ExpandRaceRequests(rr)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateWireRequests(ctx, "RaceHTTP", reqs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RaceHTTP requires task traffic recording"), nil
			}
			if strings.TrimSpace(in.Mode) == wire.ModeH2SinglePacket {
				for i := range reqs {
					if len(reqs[i].RawWire) > 0 {
						return actool.Errorf(fmt.Sprintf("RaceHTTP request %d: raw_wire is not supported in h2_single_packet mode; use last_byte_h1", i)), nil
					}
				}
			}
			// Lease acquisition happens only after batch-shape, target and
			// egress validation, so a rejected batch never holds host leases.
			if err := intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			rr.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", "")
			}
			res, err := wire.RaceHTTP(ctx, rr, wirePolicyDial(ctx, "RaceHTTP"))
			if err != nil && len(res.Attempts) == 0 {
				if res.TransportError {
					notifyWireTransportError(ctx, reqs[0])
				}
				return actool.Errorf(err.Error()), nil
			}
			recordingErrors := []string{}
			perAttemptRecording := make([]string, len(res.Attempts))
			notifiedTransport := map[string]bool{}
			if res.TransportError {
				key := wireRequestMethod(reqs[0]) + " " + reqs[0].URL
				notifiedTransport[key] = true
				notifyWireTransportError(ctx, reqs[0])
			}
			for i := range res.Attempts {
				a := &res.Attempts[i]
				if len(a.ResponseHead) == 0 && a.TransportError {
					key := wireRequestMethod(reqs[i]) + " " + reqs[i].URL
					if !notifiedTransport[key] {
						notifiedTransport[key] = true
						notifyWireTransportError(ctx, reqs[i])
					}
				}
				if len(a.ResponseHead) == 0 || a.StatusCode == 0 {
					continue
				}
				id, rerr := recordWireExchange(ctx, reqs[i], *a, a.Error)
				if rerr != nil {
					perAttemptRecording[i] = rerr.Error()
					recordingErrors = append(recordingErrors, fmt.Sprintf("attempt %d: %v", i, rerr))
					continue
				}
				a.ExchangeID = id
				res.ExchangeIDs = append(res.ExchangeIDs, id)
			}
			type attemptSummary struct {
				Index          int    `json:"index"`
				Status         int    `json:"status"`
				ExchangeID     string `json:"exchange_id"`
				DurationMS     int64  `json:"duration_ms"`
				Truncated      bool   `json:"truncated"`
				Error          string `json:"error,omitempty"`
				RecordingError string `json:"recording_error,omitempty"`
			}
			attempts := make([]attemptSummary, 0, len(res.Attempts))
			incomplete := err != nil
			for i, a := range res.Attempts {
				if a.Error != "" || a.Truncated {
					incomplete = true
				}
				attempts = append(attempts, attemptSummary{
					Index: i, Status: a.StatusCode, ExchangeID: a.ExchangeID, DurationMS: a.DurationMS,
					Truncated: a.Truncated, Error: a.Error, RecordingError: perAttemptRecording[i],
				})
			}
			out := map[string]any{
				"mode":                res.Mode,
				"count":               res.Count,
				"status_distribution": res.StatusDistribution,
				"header_signatures":   res.HeaderSignatures,
				"time_window_ms":      res.TimeWindowMS,
				"exchange_ids":        res.ExchangeIDs,
				"attempts":            attempts,
			}
			if err != nil {
				out["error"] = err.Error()
			}
			if len(recordingErrors) > 0 {
				out["recording_errors"] = recordingErrors
			}
			b, _ := json.Marshal(out)
			if incomplete {
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}
