package mcphttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The MCP 2026-07-28 ("modern") client profile for Streamable HTTP. See docs/mcp-remote-clients.md
// for the transport-by-era compatibility matrix.
//
// Modern is stateless: there is no initialize handshake, no notifications/initialized, no
// Mcp-Session-Id and no session DELETE (all of that stays scoped to the legacy era). Every
// request carries its version and (empty) client capabilities in params._meta and mirrors them
// into HTTP headers (MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Param-*).
const (
	modernVersion = "2026-07-28"

	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaClientInfo   = "io.modelcontextprotocol/clientInfo"
	metaClientCaps   = "io.modelcontextprotocol/clientCapabilities"
	hdrMethod        = "Mcp-Method"
	hdrName          = "Mcp-Name"
	hdrParamPrefix   = "Mcp-Param-"
	codeHeaderMismat = -32020
	codeMissingCap   = -32021
	codeUnsupVersion = -32022
)

// Profiles select which protocol era a Streamable HTTP client speaks.
const (
	// ProfileAuto probes with server/discover and falls back to the legacy initialize handshake
	// only when the server does not answer like a modern one. It is what New uses.
	ProfileAuto = "auto"
	// ProfileLegacy speaks the initialize handshake only (2025-06-18, 2025-03-26, 2024-11-05).
	ProfileLegacy = "legacy"
	// ProfileModern speaks 2026-07-28 only and fails against a server that does not.
	ProfileModern = "modern"
)

// maxErrorBody bounds the error body read for a non-2xx response (a JSON-RPC error is small).
const maxErrorBody = 64 << 10

// httpStatusError is a non-2xx reply; RPC is the JSON-RPC error in its body, if it has one.
type httpStatusError struct {
	Status int
	Body   string
	RPC    *rpcError
}

func (e *httpStatusError) Error() string {
	if e.RPC != nil {
		return fmt.Sprintf("mcp http %d: %s", e.Status, e.RPC.Error())
	}
	return fmt.Sprintf("mcp http %d: %s", e.Status, strings.TrimSpace(truncate(e.Body, 2048)))
}

func (e *httpStatusError) Unwrap() error {
	if e.RPC == nil {
		return nil
	}
	return e.RPC
}

func newHTTPStatusError(status int, body []byte) *httpStatusError {
	e := &httpStatusError{Status: status, Body: string(body)}
	if env, err := decodeEnvelope(body); err == nil && present(env.Error) {
		var re rpcError
		if json.Unmarshal(env.Error, &re) == nil {
			e.RPC = &re
		}
	}
	return e
}

func isModernCode(code int) bool {
	return code == codeHeaderMismat || code == codeMissingCap || code == codeUnsupVersion
}

// modernRefusal is a successful discover answer that identifies a modern server we cannot use.
type modernRefusal struct{ msg string }

func (e *modernRefusal) Error() string { return e.msg }

func isModernError(err error) bool {
	var mr *modernRefusal
	if errors.As(err, &mr) {
		return true
	}
	var re *rpcError
	return errors.As(err, &re) && isModernCode(re.Code)
}

// legacySignal reports whether a failed discover probe identifies a legacy (or non-MCP-modern)
// server, so the initialize handshake should follow. A recognised modern error, a transport
// failure (network, timeout, cancellation) and any status other than 400/404/405 do not: they
// are returned to the caller instead of being retried under another protocol.
func legacySignal(err error) bool {
	if isModernError(err) {
		return false
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return false
	}
	var hs *httpStatusError
	if errors.As(err, &hs) {
		return hs.Status == 400 || hs.Status == 404 || hs.Status == 405
	}
	return true // a JSON-RPC error, or a body that is not a modern JSON-RPC answer
}

// decorateModernError turns the modern protocol errors into actionable diagnostics while keeping
// the original error reachable through errors.As.
func decorateModernError(err error) error {
	var re *rpcError
	if !errors.As(err, &re) {
		return err
	}
	switch re.Code {
	case codeUnsupVersion:
		var d struct {
			Supported []string `json:"supported"`
			Requested string   `json:"requested"`
		}
		_ = json.Unmarshal(re.Data, &d)
		return fmt.Errorf("mcp: the server does not support protocol version %s (it supports: %s); ARTEX implements %s and legacy %s: %w",
			modernVersion, strings.Join(d.Supported, ", "), modernVersion, strings.Join(supportedVersions, ", "), err)
	case codeMissingCap:
		return fmt.Errorf("mcp: the server requires a client capability ARTEX does not implement (ARTEX advertises none), so this interaction is unsupported: %w", err)
	case codeHeaderMismat:
		return fmt.Errorf("mcp: the server rejected the request headers as not matching the body; the call was not retried (refresh the tool list and call again): %w", err)
	}
	return err
}

func (c *Client) isModern() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.era == ProfileModern
}

func clientMeta() map[string]any {
	return map[string]any{
		metaVersion:    modernVersion,
		metaClientInfo: map[string]any{"name": "artex", "version": "0.2"},
		// ARTEX implements no optional client capability (no sampling, elicitation or roots).
		metaClientCaps: map[string]any{},
	}
}

// withMeta returns params (a map or nil) with the per-request metadata the modern era requires.
func withMeta(params any) map[string]any {
	out := map[string]any{}
	if m, ok := params.(map[string]any); ok {
		for k, v := range m {
			out[k] = v
		}
	}
	out["_meta"] = clientMeta()
	return out
}

// discover is the modern opening request: server/discover has no side effect, so it is also the
// only thing a compatibility probe sends.
func (c *Client) discover(ctx context.Context) error {
	raw, err := c.rpc(ctx, "server/discover", withMeta(nil), true, nil)
	if err != nil {
		return err
	}
	var res struct {
		SupportedVersions []string                   `json:"supportedVersions"`
		Capabilities      map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.SupportedVersions) == 0 {
		return errors.New("mcp: server/discover result must be an object with supportedVersions")
	}
	found := false
	for _, v := range res.SupportedVersions {
		found = found || v == modernVersion
	}
	if !found {
		return &modernRefusal{fmt.Sprintf("mcp: the server supports protocol versions %s but not %s; ARTEX implements %s and legacy %s",
			strings.Join(res.SupportedVersions, ", "), modernVersion, modernVersion, strings.Join(supportedVersions, ", "))}
	}
	if !present(res.Capabilities["tools"]) {
		return &modernRefusal{"mcp: server did not advertise the tools capability in its server/discover result, so it cannot serve tools/list or tools/call"}
	}
	c.mu.Lock()
	c.era = ProfileModern
	c.protocol = modernVersion
	c.mu.Unlock()
	return nil
}

// connect settles the protocol era for a Streamable HTTP client.
func (c *Client) connect(ctx context.Context, profile string) error {
	switch profile {
	case ProfileLegacy:
		return c.initializeLegacy(ctx)
	case ProfileModern:
		return decorateModernError(c.discover(ctx))
	case "", ProfileAuto:
		err := c.discover(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || !legacySignal(err) {
			return decorateModernError(err)
		}
		return c.initializeLegacy(ctx)
	}
	return fmt.Errorf("mcp: unknown profile %q (want %q, %q or %q)", profile, ProfileAuto, ProfileLegacy, ProfileModern)
}

func (c *Client) initializeLegacy(ctx context.Context) error {
	c.mu.Lock()
	c.era = ProfileLegacy
	c.mu.Unlock()
	return c.initialize(ctx)
}

// checkResultType refuses a result that is not "complete": input_required (multi round-trip
// requests) needs a client capability ARTEX does not advertise, and any other value is unknown.
func checkResultType(raw json.RawMessage) error {
	var r struct {
		ResultType string `json:"resultType"`
	}
	if json.Unmarshal(raw, &r) != nil || r.ResultType == "" || r.ResultType == "complete" {
		return nil
	}
	if r.ResultType == "input_required" {
		return errors.New("mcp: the server asked for further input (resultType \"input_required\"), which this client cannot provide; the call was not retried")
	}
	return fmt.Errorf("mcp: the server answered with resultType %q, which this client does not support", truncate(r.ResultType, 60))
}

// --- Mcp-Name / Mcp-Param-* header encoding ---

// headerValue encodes v for a header: plain when it is visible ASCII without leading or trailing
// space and does not look like the Base64 sentinel, otherwise =?base64?<utf-8 base64>?=.
func headerValue(v string) string {
	plain := v == strings.TrimSpace(v) && !(strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?="))
	for i := 0; plain && i < len(v); i++ {
		b := v[i]
		plain = b == '\t' || (b >= 0x20 && b <= 0x7e)
	}
	if plain {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

var headerToken = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

const maxSafeInt = 1<<53 - 1

type headerParam struct {
	name string // the Mcp-Param-<name> suffix
	path []string
	typ  string // integer | string | boolean
}

// headerParams extracts the x-mcp-header annotations of an inputSchema. A violation of the
// annotation rules (empty or non-token name, duplicate name, a non-primitive or number type, or
// an annotation that is not statically reachable through "properties") invalidates the tool.
func headerParams(schema map[string]any) ([]headerParam, error) {
	var out []headerParam
	seen := map[string]bool{}
	var walk func(node map[string]any, path []string) error
	walk = func(node map[string]any, path []string) error {
		if v, ok := node["x-mcp-header"]; ok {
			name, _ := v.(string)
			if name == "" || !headerToken.MatchString(name) {
				return fmt.Errorf("x-mcp-header %q is not a valid header name", name)
			}
			if seen[strings.ToLower(name)] {
				return fmt.Errorf("x-mcp-header %q is used more than once", name)
			}
			seen[strings.ToLower(name)] = true
			typ, _ := node["type"].(string)
			if typ != "integer" && typ != "string" && typ != "boolean" {
				return fmt.Errorf("x-mcp-header %q is on a %q parameter; only integer, string and boolean are allowed", name, typ)
			}
			out = append(out, headerParam{name: name, path: append([]string(nil), path...), typ: typ})
		}
		props, _ := node["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if child, ok := props[k].(map[string]any); ok {
				if err := walk(child, append(path, k)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(schema, nil); err != nil {
		return nil, err
	}
	if total := countAnnotations(schema, 0); total != len(out) {
		return nil, errors.New("x-mcp-header is applied to a property that is not statically reachable through properties")
	}
	return out, nil
}

func countAnnotations(v any, depth int) int {
	if depth > 64 {
		return 0
	}
	n := 0
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["x-mcp-header"]; ok {
			n++
		}
		for _, c := range t {
			n += countAnnotations(c, depth+1)
		}
	case []any:
		for _, c := range t {
			n += countAnnotations(c, depth+1)
		}
	}
	return n
}

// paramHeaders builds the Mcp-Param-* headers for one call from its arguments. A missing or null
// value omits the header; a value that does not fit its declared type or the safe integer range
// refuses the call before anything is sent.
func paramHeaders(params []headerParam, arguments json.RawMessage) (map[string]string, error) {
	if len(params) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(arguments)))
	dec.UseNumber()
	var args any
	if err := dec.Decode(&args); err != nil {
		return nil, fmt.Errorf("arguments: %w", err)
	}
	out := map[string]string{}
	for _, p := range params {
		cur := args
		for _, k := range p.path {
			m, ok := cur.(map[string]any)
			if !ok {
				cur = nil
				break
			}
			cur = m[k]
		}
		if cur == nil {
			continue
		}
		var s string
		switch p.typ {
		case "string":
			v, ok := cur.(string)
			if !ok {
				return nil, fmt.Errorf("argument %s must be a string to be mirrored into %s%s", strings.Join(p.path, "."), hdrParamPrefix, p.name)
			}
			s = v
		case "boolean":
			v, ok := cur.(bool)
			if !ok {
				return nil, fmt.Errorf("argument %s must be a boolean to be mirrored into %s%s", strings.Join(p.path, "."), hdrParamPrefix, p.name)
			}
			s = fmt.Sprint(v)
		case "integer":
			n, ok := cur.(json.Number)
			i, err := n.Int64()
			if !ok || err != nil || i > maxSafeInt || i < -maxSafeInt {
				return nil, fmt.Errorf("argument %s must be an integer within ±(2^53-1) to be mirrored into %s%s", strings.Join(p.path, "."), hdrParamPrefix, p.name)
			}
			s = fmt.Sprint(i)
		}
		out[hdrParamPrefix+p.name] = headerValue(s)
	}
	return out, nil
}

// callTool sends tools/call in the connection's era.
func (c *Client) callTool(ctx context.Context, name string, arguments json.RawMessage) (json.RawMessage, error) {
	params := map[string]any{"name": name, "arguments": arguments}
	if !c.isModern() {
		return c.call(ctx, "tools/call", params)
	}
	if err := c.refreshIfStale(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	hp := c.headerParams[name]
	c.mu.Unlock()
	hdrs, err := paramHeaders(hp, arguments)
	if err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	if hdrs == nil {
		hdrs = map[string]string{}
	}
	hdrs[hdrName] = headerValue(name)
	// A tools/call is never replayed: any failure (including a header mismatch or a connection
	// that ended mid-response) is returned as is, because the server may have run the tool.
	return c.rpc(ctx, "tools/call", withMeta(params), true, hdrs)
}

// refreshIfStale re-lists the tools when a positive ttlMs of the last tools/list has elapsed, so
// output schemas and x-mcp-header annotations are not used past their stated freshness. Per the
// caching spec a ttlMs of 0 or none is "immediately stale", which only says the client MAY re-fetch
// every time; this Client does not re-list before each call in that case (it would double every
// call), and a stale annotation surfaces as a HeaderMismatch error that is never replayed. The
// Client is per credential and short-lived, so it never shares a "private" cacheScope across
// authorization contexts (the persisted tool-name cache is per server row, i.e. per configured
// credential).
func (c *Client) refreshIfStale(ctx context.Context) error {
	c.mu.Lock()
	ttl, at := c.listTTL, c.listAt
	c.mu.Unlock()
	if ttl <= 0 || at.IsZero() || time.Since(at) <= ttl {
		return nil
	}
	if _, err := c.Tools(ctx); err != nil {
		return fmt.Errorf("mcp: tool metadata is past its ttl and could not be refreshed: %w", err)
	}
	return nil
}

// filterModernTools drops tools whose x-mcp-header annotations violate the rules (the rest stay
// usable) and records the valid annotations.
func (c *Client) filterModernTools(all []remoteTool) ([]remoteTool, map[string][]headerParam) {
	kept := make([]remoteTool, 0, len(all))
	params := map[string][]headerParam{}
	for _, rt := range all {
		hp, err := headerParams(rt.InputSchema)
		if err != nil {
			log.Printf("[mcp] %s: tool %q excluded: %v", c.server, rt.Name, err)
			continue
		}
		if len(hp) > 0 {
			params[rt.Name] = hp
		}
		kept = append(kept, rt)
	}
	return kept, params
}
