package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

// Asset sync (OASM data source).
//
// OASM (Open Attack Surface Management) keeps the assets of a workspace: targets, hosts,
// services, HTTP responses and technologies. Its MCP server is called here as a plain API: the
// backend sends fixed tools/call requests and maps the rows, no model takes part. The data
// source is an http-transport MCP row named "OASM" (URL + x-oasm-api-key header), like the
// ScopeSentry one in sync_scopesentry.go.
//
// MCP rather than OASM's REST API: an API key is limited to one REST request per second and
// cannot reach the attack surface query route at all, while the MCP tool of the same query
// language takes the key and has no such limit.

const (
	oasmMCPName   = "OASM"
	oasmKeyHeader = "x-oasm-api-key"

	oasmQueryTool = "query_attack_surface"
	// oasmQueryName is the name of the single query each call sends.
	oasmQueryName = "q"
	// oasmPageLimit is the largest page OASM serves to an MCP client. A page can hold fewer
	// rows although more follow: OASM also cuts it at 64 KiB.
	oasmPageLimit = 200
	oasmListLimit = 50
	// oasmMaxDetailRows caps the address and technology rows of one entry. They only decorate
	// hosts and services, and each of those has several.
	oasmMaxDetailRows = 4 * syncMaxPerType
	oasmMaxTargets    = 200
	oasmMaxAttempts   = 3
	// oasmMaxMessages and oasmMaxMessageRunes bound the warnings and the errors of one sync:
	// OASM chooses how many values are invalid, and how long they are.
	oasmMaxMessages     = 100
	oasmMaxMessageRunes = 500

	// oasmUnknownService names the services OASM has no protocol for: it stores a port
	// number only, and a name guessed from the port would be recorded as a fact.
	oasmUnknownService = "unknown"
	// oasmCutMark ends a string that OASM shortened to its response limit.
	oasmCutMark = "…"
)

// Variables for tests.
var (
	// oasmRetryDelay is the first wait before a transient error is retried.
	oasmRetryDelay = time.Second
	// oasmMaxBytes bounds the rows one listing holds in memory. OASM serves pages of
	// 64 KiB, so only a server that breaks its own limits gets near it.
	oasmMaxBytes = 64 << 20
)

// oasmCaller is the part of mcphttp.Client the sync needs.
type oasmCaller interface {
	Call(ctx context.Context, tool string, args any) (string, error)
}

// oasmError is an error an OASM tool reported inside a successful MCP result.
type oasmError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Issues  []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"issues"`
}

func (e *oasmError) Error() string {
	var b strings.Builder
	b.WriteString("OASM: ")
	b.WriteString(cmp.Or(e.Message, e.Code, "unknown error"))
	for i, issue := range e.Issues {
		if i == 3 {
			break
		}
		fmt.Fprintf(&b, "; %s: %s", issue.Path, issue.Message)
	}
	return b.String()
}

func (e *oasmError) transient() bool { return e.Code == "BUSY" || e.Code == "QUERY_TIMEOUT" }

// oasmLocalError is a message written here. It holds no text of OASM, so it can be shown.
type oasmLocalError string

func (e oasmLocalError) Error() string { return string(e) }

// oasmReadPermissions are the permissions of the read preset of an OASM API key.
var oasmReadPermissions = []string{"asset.read", "target.read", "vulnerability.read", "project.read"}

// oasmErrorText returns the message an API response may show for err. OASM, or a proxy before it,
// can repeat the API key in an error, so none of its text is passed on: the message names the kind
// of the error only, and an error of an unknown kind gets a general one.
func oasmErrorText(err error) string {
	var (
		local    oasmLocalError
		status   *mcphttp.HTTPError
		reported *oasmError
		cert     *tls.CertificateVerificationError
		request  *url.Error
		syntax   *json.SyntaxError
		mismatch *json.UnmarshalTypeError
	)
	text := err.Error()
	switch {
	case errors.As(err, &local):
		return string(local)
	case errors.Is(err, context.Canceled):
		return "the request to OASM was cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "OASM did not answer in time"
	case errors.As(err, &status):
		switch status.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Sprintf("OASM refused the API key (HTTP %d); enter a valid key with the read preset", status.StatusCode)
		case http.StatusNotFound:
			return "no MCP server answers at the MCP URL (HTTP 404); check its path"
		}
		return fmt.Sprintf("the OASM server answered with HTTP %d", status.StatusCode)
	case errors.As(err, &cert):
		return "the TLS certificate of the OASM server is not trusted"
	case errors.As(err, &request) && strings.Contains(text, mcphttp.AllowLocalTargetsEnv):
		return "ARTEX does not connect to a loopback or link-local address; when it runs in a container, use host.docker.internal, else set " + mcphttp.AllowLocalTargetsEnv + "=1"
	case errors.As(err, &request):
		return "could not connect to OASM; check the MCP URL and that the server is running"
	case strings.Contains(text, "API key is no longer valid"):
		return "OASM refused the API key; enter a valid key with the read preset"
	case strings.Contains(text, "permission"):
		for _, name := range oasmReadPermissions {
			if strings.Contains(text, name) {
				return fmt.Sprintf("the OASM API key lacks the %s permission; create a key with the read preset", name)
			}
		}
		return "the OASM API key lacks a permission; create a key with the read preset"
	case errors.As(err, &reported) && reported.transient():
		return "OASM is busy or the query took too long; try again later"
	case errors.As(err, &reported) && reported.Code == "INVALID_QUERY":
		return "OASM refused the query; this version of OASM may not be supported"
	case errors.As(err, &syntax), errors.As(err, &mismatch):
		return "the answer of OASM is not valid; check that the MCP URL is right and this version of OASM is supported"
	}
	return "OASM reported an error; its text is not shown because it can contain the API key, see the log of OASM"
}

// parseOASMError reads the "error" member of a tool result: a string or an object.
// It returns nil when there is none.
func parseOASMError(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return &oasmError{Message: text}
	}
	e := &oasmError{}
	if err := json.Unmarshal(raw, e); err != nil {
		return &oasmError{Message: string(raw)}
	}
	return e
}

// oasmCall runs one OASM tool and decodes its result into out. OASM reports a refusal (missing
// permission, invalid query) as a normal result without isError, so the result is checked
// here: otherwise it would read as an empty list.
func oasmCall(ctx context.Context, c oasmCaller, tool string, args, out any) error {
	text, err := c.Call(ctx, tool, args)
	if err != nil {
		return err
	}
	raw := []byte(strings.TrimSpace(text))
	var refusal string
	if json.Unmarshal(raw, &refusal) == nil {
		return &oasmError{Message: refusal}
	}
	var env struct {
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("OASM: failed to parse the %s result: %w", tool, err)
	}
	if err := parseOASMError(env.Error); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("OASM: failed to parse the %s result: %w", tool, err)
	}
	return nil
}

type oasmQueryResult struct {
	Rows       []json.RawMessage `json:"rows"`
	NextCursor string            `json:"nextCursor"`
	Truncated  bool              `json:"truncated"`
	Error      json.RawMessage   `json:"error"`
}

// oasmQuery runs one attack surface query, retrying when OASM is busy or timed out.
// projectID restricts it to the assets of one project; empty means the whole workspace.
func oasmQuery(ctx context.Context, c oasmCaller, projectID string, query map[string]any) (*oasmQueryResult, error) {
	args := map[string]any{"queries": map[string]any{oasmQueryName: query}}
	if projectID != "" {
		args["projectId"] = projectID
	}
	delay := oasmRetryDelay
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := oasmQueryOnce(ctx, c, args)
		var oe *oasmError
		if err == nil || attempt == oasmMaxAttempts || !errors.As(err, &oe) || !oe.transient() {
			return res, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
	}
}

func oasmQueryOnce(ctx context.Context, c oasmCaller, args any) (*oasmQueryResult, error) {
	var out struct {
		Data map[string]*oasmQueryResult `json:"data"`
	}
	if err := oasmCall(ctx, c, oasmQueryTool, args, &out); err != nil {
		return nil, err
	}
	res := out.Data[oasmQueryName]
	if res == nil {
		return nil, oasmLocalError("OASM: the query returned no result")
	}
	if err := parseOASMError(res.Error); err != nil {
		return nil, err
	}
	return res, nil
}

// oasmQueryAll reads every page of a query, up to maxRows. Only an empty nextCursor ends it:
// a short page does not mean the last one (see oasmPageLimit). A listing that cannot be
// finished is an error, never a silently shorter result.
func oasmQueryAll(ctx context.Context, c oasmCaller, projectID string, query map[string]any, maxRows int) (rows []json.RawMessage, truncated bool, err error) {
	seen := map[string]bool{}
	cursor := ""
	size := 0
	for {
		page := make(map[string]any, len(query)+2)
		for k, v := range query {
			page[k] = v
		}
		page["limit"] = oasmPageLimit
		if cursor != "" {
			page["cursor"] = cursor
		}
		res, err := oasmQuery(ctx, c, projectID, page)
		if err != nil {
			return nil, false, err
		}
		if len(res.Rows) == 0 && res.Truncated {
			return nil, false, oasmLocalError("OASM: a row is larger than the response limit")
		}
		if len(res.Rows) == 0 && res.NextCursor != "" {
			return nil, false, oasmLocalError("OASM: paging does not advance (empty page)")
		}
		for _, row := range res.Rows {
			size += len(row)
		}
		if size > oasmMaxBytes {
			return nil, false, oasmLocalError(fmt.Sprintf("OASM: the listing is larger than %d MiB", oasmMaxBytes>>20))
		}
		rows = append(rows, res.Rows...)
		if len(rows) > maxRows || (len(rows) == maxRows && res.NextCursor != "") {
			return rows[:maxRows], true, nil
		}
		if res.NextCursor == "" {
			return rows, false, nil
		}
		if seen[res.NextCursor] {
			return nil, false, oasmLocalError("OASM: paging does not advance (repeated cursor)")
		}
		seen[res.NextCursor] = true
		cursor = res.NextCursor
	}
}

// oasmAssetQueries returns the queries of one selected project or target, by row kind.
// Repositories are not hosts, and disabled hosts were switched off in OASM: both stay out.
func oasmAssetQueries(dimension, id string) map[string]map[string]any {
	cond := func(field, op, value string) any {
		return map[string]any{"field": field, "op": op, "value": value}
	}
	build := func(from, hostPrefix, targetField string, fields ...string) map[string]any {
		var items []any
		if hostPrefix != "-" {
			items = append(items, cond(hostPrefix+"kind", "neq", "repository"), cond(hostPrefix+"isEnabled", "eq", "true"))
		}
		if dimension == "target" {
			items = append(items, cond(targetField, "eq", id))
		}
		q := map[string]any{"from": from, "select": fields}
		if len(items) > 0 {
			q["where"] = map[string]any{"logic": "and", "items": items}
		}
		return q
	}
	return map[string]map[string]any{
		"hosts": build("hosts", "", "target.id", "id", "value", "kind"),
		"ips":   build("ips", "host.", "host.target.id", "ip", "host.id"),
		"services": build("services", "host.", "target.id", "id", "port", "host.value", "host.kind",
			"http.url", "http.title", "http.statusCode", "http.contentLength", "http.failed"),
		// Joined to the services by id, so rows of a host left out above are ignored.
		"technologies": build("technologies", "-", "service.target.id", "name", "version", "service.id"),
	}
}

// ---------- data source ----------

// parseOASMURL validates the MCP endpoint of the data source. The URL is stored and shown as plain
// text, so it must not carry a secret. OASM takes the key in a header and needs no query, so any
// query is refused: a list of secret parameter names would miss some.
func parseOASMURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, oasmLocalError("the MCP URL must be an absolute http or https URL")
	}
	if u.User != nil {
		return nil, oasmLocalError("the MCP URL must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, oasmLocalError("the MCP URL must not contain a query or a fragment; enter the key in the API key field")
	}
	return u, nil
}

// shownOASMURL returns a stored URL without the parts that can hold a secret, or "" for text that
// is no URL, which can be a key entered in the wrong field. Such a value can be in the database
// although parseOASMURL refuses it: a server gets the name OASM after it was stored.
func shownOASMURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// oasmOrigin identifies a project of an OASM server. A project name is unique in one workspace
// only, by exact spelling, and can change, so the origin does not contain the name. The server is
// its scheme, host, effective port and path.
func oasmOrigin(u *url.URL, projectID string) string {
	host, port := httpEndpoint(u.String())
	return "oasm:" + u.Scheme + "://" + net.JoinHostPort(strings.ToLower(host), port) +
		strings.TrimRight(u.EscapedPath(), "/") + "#" + projectID
}

// isOASM reports whether m is an OASM server: the data source, or one that an operator added on the
// MCP page under another name.
func isOASM(m *db.MCPServer) bool {
	if strings.EqualFold(strings.TrimSpace(m.Name), oasmMCPName) {
		return true
	}
	for header := range jsonStrMap(m.Env) {
		if strings.EqualFold(strings.TrimSpace(header), oasmKeyHeader) {
			return true
		}
	}
	return false
}

// oasmSecrets returns the credentials that requests to the OASM server m carry; none for any
// other server.
func oasmSecrets(m *db.MCPServer) (secrets []string) {
	if !isOASM(m) {
		return nil
	}
	for header, value := range jsonStrMap(m.Env) {
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(header)) {
		case "authorization":
			if _, token, ok := strings.Cut(value, " "); ok {
				value = strings.TrimSpace(token)
			}
		case oasmKeyHeader:
		default:
			continue
		}
		if len(value) >= 4 { // a shorter one would be cut out of ordinary words
			secrets = append(secrets, value)
		}
	}
	return secrets
}

// oasmClient dials the configured OASM MCP server and returns its URL. Callers must Close the
// client: OASM allows an API key three open sessions.
func (s *Server) oasmClient(ctx context.Context) (*mcphttp.Client, *url.URL, error) {
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		return nil, nil, oasmLocalError("failed to read the OASM data source: " + err.Error())
	}
	if m == nil || m.URL == "" || !envHasValue(m.Env) {
		return nil, nil, oasmLocalError("the OASM data source is not configured; enter its MCP URL and API key first")
	}
	if !m.Enabled {
		return nil, nil, oasmLocalError("the OASM data source is disabled; enable it first")
	}
	u, err := parseOASMURL(m.URL) // the MCP page can store any URL
	if err != nil {
		return nil, nil, err
	}
	cl, err := dialOASM(ctx, m)
	return cl, u, err
}

func dialOASM(ctx context.Context, m *db.MCPServer) (*mcphttp.Client, error) {
	if m.Transport != "http" {
		return nil, oasmLocalError(fmt.Sprintf("the MCP server %s uses the %s transport; the asset sync needs http", m.Name, m.Transport))
	}
	cl, err := mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
	if err != nil {
		return nil, err
	}
	cl.HideSecrets(oasmSecrets(m)...)
	return cl, nil
}

// probeOASM connects and reads one project and one target, so that a key without the needed
// permissions is reported when it is entered, not at the first sync.
func probeOASM(ctx context.Context, m *db.MCPServer) error {
	cl, err := dialOASM(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	var projects struct{}
	if err := oasmCall(ctx, cl, "list_projects", map[string]any{"page": 1, "limit": 1}, &projects); err != nil {
		return err
	}
	_, err = oasmQuery(ctx, cl, "", map[string]any{"from": "targets", "select": []string{"id"}, "limit": 1})
	return err
}

// GET /api/sync/oasm/status
func (s *Server) syncOASMStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"exists": m != nil, "configured": false, "enabled": false, "reachable": false,
		"tools": []string{}, "error": "",
	}
	if m == nil {
		writeJSON(w, 200, resp)
		return
	}
	configured := m.URL != "" && envHasValue(m.Env)
	resp["configured"], resp["enabled"], resp["url"] = configured, m.Enabled, shownOASMURL(m.URL)
	if m.Tools != nil {
		resp["tools"] = m.Tools
	}
	if configured && m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		// A refused URL is not dialed: a connection error repeats the whole URL.
		_, perr := parseOASMURL(m.URL)
		if perr == nil {
			perr = probeOASM(ctx, m)
		}
		if perr != nil {
			resp["error"] = oasmErrorText(perr)
		} else {
			resp["reachable"] = true
		}
	}
	writeJSON(w, 200, resp)
}

// POST /api/sync/oasm/datasource — creates or updates the data source and enables it.
func (s *Server) syncOASMDatasource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL    string `json:"url"`
		APIKey string `json:"api_key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	body.URL, body.APIKey = strings.TrimSpace(body.URL), strings.TrimSpace(body.APIKey)
	if _, err := parseOASMURL(body.URL); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		m = &db.MCPServer{Name: oasmMCPName, Transport: "http"}
	}
	if m.Transport != "http" {
		writeErr(w, 409, fmt.Sprintf("an MCP server named %s with the %s transport exists; rename it first", m.Name, m.Transport))
		return
	}
	if body.APIKey == "" {
		if !envHasValue(m.Env) {
			writeErr(w, 400, "the API key is required")
			return
		}
		// The stored key belongs to the URL it was entered for, as in unmaskMCPEnv.
		if m.URL != body.URL {
			writeErr(w, 400, "the MCP URL changed: enter the API key again")
			return
		}
	} else {
		// Replaces every header: OASM refuses a request that carries two different keys.
		env, err := json.Marshal(map[string]string{oasmKeyHeader: body.APIKey})
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		m.Env = env
	}
	if m.URL != body.URL {
		m.Insecure = false // accepted for the previous server only
	}
	m.URL, m.Enabled = body.URL, true

	id, err := pg.SaveMCP(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	// Best effort: fills the tool cache. The status route reports a failing connection.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	_ = s.discoverAndCacheMCP(ctx, m)
	writeJSON(w, 200, map[string]any{"id": id, "enabled": m.Enabled})
}

// ---------- lists ----------

// oasmListClient opens the client of a list request, or answers the request with the error.
func (s *Server) oasmListClient(ctx context.Context, w http.ResponseWriter) *mcphttp.Client {
	if s.pg(w) == nil {
		return nil
	}
	cl, _, err := s.oasmClient(ctx)
	if err != nil {
		writeErr(w, 502, oasmErrorText(err))
		return nil
	}
	return cl
}

// GET /api/sync/oasm/projects?page=&size=&search=
func (s *Server) syncOASMProjects(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl := s.oasmListClient(ctx, w)
	if cl == nil {
		return
	}
	defer cl.Close()

	args := map[string]any{"page": queryInt(r, "page", 1), "limit": min(queryInt(r, "size", oasmListLimit), 100)}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		args["search"] = q
	}
	var res struct {
		Data []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			TotalAssets int    `json:"totalAssets"`
		} `json:"data"`
		HasNextPage bool `json:"hasNextPage"`
	}
	if err := oasmCall(ctx, cl, "list_projects", args, &res); err != nil {
		writeErr(w, 502, oasmErrorText(err))
		return
	}
	projects := make([]map[string]any, 0, len(res.Data))
	for _, p := range res.Data {
		projects = append(projects, map[string]any{"id": p.ID, "name": p.Name, "asset_count": p.TotalAssets})
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "has_next": res.HasNextPage})
}

// GET /api/sync/oasm/targets?cursor=&search=
func (s *Server) syncOASMTargets(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl := s.oasmListClient(ctx, w)
	if cl == nil {
		return
	}
	defer cl.Close()

	items := []any{map[string]any{"field": "type", "op": "neq", "value": "GIT_ORG"}}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		items = append(items, map[string]any{"field": "value", "op": "contains", "value": q})
	}
	query := map[string]any{
		"from": "targets", "select": []string{"id", "value", "type"}, "limit": oasmListLimit,
		"where": map[string]any{"logic": "and", "items": items},
	}
	cursor := r.URL.Query().Get("cursor")
	if cursor != "" {
		query["cursor"] = cursor
	}
	res, err := oasmQuery(ctx, cl, "", query)
	if err != nil {
		writeErr(w, 502, oasmErrorText(err))
		return
	}
	if cursor != "" && res.NextCursor == cursor {
		writeErr(w, 502, "OASM: paging does not advance (repeated cursor)")
		return
	}
	targets := make([]oasmTarget, 0, len(res.Rows))
	for _, raw := range res.Rows {
		var t oasmTarget
		if err := json.Unmarshal(raw, &t); err != nil {
			writeErr(w, 502, "failed to parse the target list: "+oasmErrorText(err))
			return
		}
		targets = append(targets, t)
	}
	writeJSON(w, 200, map[string]any{"targets": targets, "next_cursor": res.NextCursor})
}

type oasmTarget struct {
	ID    string `json:"id"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

// ---------- sync ----------

type oasmSyncReq struct {
	Dimension     string   `json:"dimension"`      // "project" | "target"
	Targets       []string `json:"targets"`        // ids of the selected projects or targets
	AssetTypes    []string `json:"asset_types"`    // subdomain (hosts and their IPs) | service
	CreateCompany bool     `json:"create_company"` // project dimension only
}

// normalize validates the request and fills its defaults.
func (q *oasmSyncReq) normalize() error {
	if q.Dimension != "project" && q.Dimension != "target" {
		return errors.New("dimension must be project or target")
	}
	if len(q.Targets) == 0 {
		return errors.New("targets cannot be empty")
	}
	if len(q.Targets) > oasmMaxTargets {
		return fmt.Errorf("at most %d entries can be synced at once", oasmMaxTargets)
	}
	ids := make([]string, 0, len(q.Targets))
	for _, raw := range q.Targets {
		id, err := uuid.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid id %q", raw)
		}
		if !slices.Contains(ids, id.String()) {
			ids = append(ids, id.String())
		}
	}
	q.Targets = ids
	if len(q.AssetTypes) == 0 {
		q.AssetTypes = []string{"subdomain", "service"}
	}
	for _, at := range q.AssetTypes {
		if at != "subdomain" && at != "service" {
			return fmt.Errorf("unknown asset type %q", at)
		}
	}
	return nil
}

// POST /api/sync/oasm/sync
func (s *Server) syncOASMRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as, cs := s.assetStore(), s.companyStore()
	if as == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req oasmSyncReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if err := req.normalize(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	cl, source, err := s.oasmClient(ctx)
	if err != nil {
		writeErr(w, 502, oasmErrorText(err))
		return
	}
	defer cl.Close()

	run := newOASMSync(cl, as)
	for _, id := range req.Targets {
		if run.stopped(ctx) {
			break
		}
		if req.Dimension == "project" && req.CreateCompany {
			run.company(ctx, cs, id, oasmOrigin(source, id))
		}
		queries := oasmAssetQueries(req.Dimension, id)
		projectID := ""
		if req.Dimension == "project" {
			projectID = id
		}
		if slices.Contains(req.AssetTypes, "subdomain") {
			run.syncHosts(ctx, id, projectID, queries)
		}
		if slices.Contains(req.AssetTypes, "service") {
			run.syncServices(ctx, id, projectID, queries)
		}
	}
	if len(run.companies) > 0 {
		if err := cs.RecomputeAttribution(); err != nil {
			run.warnings = append(run.warnings, "failed to recompute the company attribution: "+err.Error())
		}
	}
	writeJSON(w, 200, map[string]any{
		"synced":    map[string]int{"subdomain": len(run.subdomains), "ip": len(run.ips), "service": len(run.services)},
		"companies": run.companies,
		"warnings":  oasmMessages(run.warnings),
		"errors":    oasmMessages(run.errs),
	})
}

// oasmMessages drops repeated messages and bounds the others; nil stays nil.
func oasmMessages(all []string) (shown []string) {
	seen := make(map[string]bool, len(all))
	for _, text := range all {
		if r := []rune(text); len(r) > oasmMaxMessageRunes {
			text = string(r[:oasmMaxMessageRunes]) + "…"
		}
		if !seen[text] {
			seen[text] = true
			shown = append(shown, text)
		}
	}
	if more := len(shown) - oasmMaxMessages; more > 0 {
		shown = append(shown[:oasmMaxMessages], fmt.Sprintf("%d more messages are not shown", more))
	}
	return shown
}

// oasmSync is the state of one sync request. The maps are keyed by what was stored already:
// selected projects can share hosts. A host or service is true once it was stored with all of its
// details; until then the next project that has it tries again.
type oasmSync struct {
	c      oasmCaller
	assets *db.AssetStore

	hosts, subdomains, services, ips map[string]bool

	companies, warnings, errs []string
	halted                    bool
}

func newOASMSync(c oasmCaller, assets *db.AssetStore) *oasmSync {
	return &oasmSync{
		c: c, assets: assets,
		hosts: map[string]bool{}, subdomains: map[string]bool{}, services: map[string]bool{}, ips: map[string]bool{},
	}
}

// stopped reports whether the request was cancelled or timed out, and records it once.
func (o *oasmSync) stopped(ctx context.Context) bool {
	if ctx.Err() != nil && !o.halted {
		o.halted = true
		o.errs = append(o.errs, "sync stopped before the end: "+ctx.Err().Error())
	}
	return o.halted
}

// fetchOASM reads all rows of one query and decodes them. ok is false when nothing can be stored.
func fetchOASM[T any](ctx context.Context, o *oasmSync, what, id, projectID string, query map[string]any, maxRows int) (out []T, ok bool) {
	rows, truncated, err := oasmQueryAll(ctx, o.c, projectID, query, maxRows)
	if err != nil {
		o.errs = append(o.errs, fmt.Sprintf("%s(%s) fetch failed: %s", what, id, oasmErrorText(err)))
		return nil, false
	}
	if truncated {
		o.warnings = append(o.warnings, fmt.Sprintf("%s(%s) hit the %d-entry cap, truncated", what, id, maxRows))
	}
	out = make([]T, 0, len(rows))
	for _, raw := range rows {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			o.errs = append(o.errs, fmt.Sprintf("%s(%s) parse failed: %s", what, id, oasmErrorText(err)))
			continue
		}
		out = append(out, v)
	}
	return out, true
}

// company creates the company of an OASM project and scopes it to the project's targets.
func (o *oasmSync) company(ctx context.Context, cs *db.CompanyStore, projectID, origin string) {
	var project struct {
		Name string `json:"name"`
	}
	if err := oasmCall(ctx, o.c, "inspect_project", map[string]any{"projectId": projectID}, &project); err != nil {
		o.warnings = append(o.warnings, fmt.Sprintf("failed to fetch details of project %s: %s", projectID, oasmErrorText(err)))
		return
	}
	name := strings.TrimSpace(project.Name)
	if name == "" {
		o.warnings = append(o.warnings, fmt.Sprintf("project %s has no name; no company created", projectID))
		return
	}
	targets, ok := fetchOASM[oasmTarget](ctx, o, "target", projectID, projectID, map[string]any{
		"from": "targets", "select": []string{"value", "type"},
		"where": map[string]any{"logic": "and", "items": []any{map[string]any{"field": "type", "op": "neq", "value": "GIT_ORG"}}},
	}, syncMaxPerType)
	if !ok {
		return
	}
	lines := make([]string, 0, len(targets))
	for _, t := range targets {
		lines = append(lines, t.Value)
	}
	// Imported from OASM, not entered by the operator: until an operator approves the rules
	// they neither attribute assets to the company nor grant sandbox egress.
	company, problems, err := cs.ImportCompany(name, lines, origin)
	for _, p := range problems {
		o.warnings = append(o.warnings, fmt.Sprintf("company %s scope: %s", company, p))
	}
	switch {
	case err == nil:
		o.companies = append(o.companies, company)
	case errors.Is(err, db.ErrCompanyNotImported):
		o.warnings = append(o.warnings, fmt.Sprintf("company %s already exists, and its scope was saved by an operator or does not come from project %s; it was not changed", company, projectID))
	case errors.Is(err, db.ErrImportWithoutScope):
		o.warnings = append(o.warnings, fmt.Sprintf("project %s has no valid target; no company was created or changed", name))
	default:
		o.warnings = append(o.warnings, fmt.Sprintf("failed to import company %s: %v", name, err))
	}
}

func (o *oasmSync) syncHosts(ctx context.Context, id, projectID string, queries map[string]map[string]any) {
	type host struct{ ID, Value, Kind string }
	type address struct {
		IP   string
		Host *struct{ ID string }
	}
	hosts, ok := fetchOASM[host](ctx, o, "subdomain", id, projectID, queries["hosts"], syncMaxPerType)
	if !ok {
		return
	}
	// Without the addresses the hosts are still worth storing; the error is reported.
	addresses, complete := fetchOASM[address](ctx, o, "ip", id, projectID, queries["ips"], oasmMaxDetailRows)
	byHost := map[string][]string{}
	for _, a := range addresses {
		if ip := net.ParseIP(strings.TrimSpace(a.IP)); ip != nil && a.Host != nil {
			byHost[a.Host.ID] = append(byHost[a.Host.ID], ip.String())
		}
	}
	for _, h := range hosts {
		if o.stopped(ctx) {
			return
		}
		if h.Value == "" || o.hosts[h.ID] {
			continue
		}
		if h.Kind == "ip" {
			o.hosts[h.ID] = o.storeIP(h.Value, "")
			continue
		}
		if err := o.storeSubdomain(h.Value, byHost[h.ID]); err != nil {
			o.errs = append(o.errs, "subdomain "+h.Value+": "+err.Error())
			continue
		}
		o.subdomains[h.ID] = true
		stored := complete
		for _, ip := range byHost[h.ID] {
			stored = o.storeIP(ip, h.Value) && stored
		}
		o.hosts[h.ID] = stored
	}
}

// storeSubdomain writes one row per record type, which is how the store keys subdomains.
func (o *oasmSync) storeSubdomain(domain string, ips []string) error {
	records := map[string][]string{}
	for _, ip := range ips {
		kind := "A"
		if net.ParseIP(ip).To4() == nil {
			kind = "AAAA"
		}
		records[kind] = append(records[kind], ip)
	}
	if len(records) == 0 {
		records[""] = nil
	}
	for kind, values := range records {
		if _, err := o.assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: domain, RecordType: kind, RecordValue: values}); err != nil {
			return err
		}
	}
	return nil
}

func (o *oasmSync) storeIP(ip, domain string) bool {
	req := db.UpsertIPReq{IP: ip}
	if domain != "" {
		req.BoundDomains = []string{domain}
	}
	if _, err := o.assets.UpsertIP(req); err != nil {
		o.errs = append(o.errs, "ip "+ip+": "+err.Error())
		return false
	}
	o.ips[ip] = true
	return true
}

type oasmService struct {
	ID   string
	Port int
	Host *struct{ Value, Kind string }
	HTTP *struct {
		URL           string
		Title         string
		StatusCode    *int
		ContentLength *int64
		Failed        bool
	}
}

func (o *oasmSync) syncServices(ctx context.Context, id, projectID string, queries map[string]map[string]any) {
	services, ok := fetchOASM[oasmService](ctx, o, "service", id, projectID, queries["services"], syncMaxPerType)
	if !ok || len(services) == 0 {
		return
	}
	type technology struct {
		Name, Version string
		Service       *struct{ ID string }
	}
	// Without the technologies the services are still worth storing; the error is reported.
	technologies, complete := fetchOASM[technology](ctx, o, "technology", id, projectID, queries["technologies"], oasmMaxDetailRows)
	byService := map[string][]string{}
	for _, t := range technologies {
		if t.Name == "" || t.Service == nil {
			continue
		}
		name := t.Name
		if t.Version != "" {
			name += ":" + t.Version
		}
		byService[t.Service.ID] = append(byService[t.Service.ID], name)
	}
	for _, sv := range services {
		if o.stopped(ctx) {
			return
		}
		if sv.Host == nil || sv.Host.Value == "" || o.services[sv.ID] {
			continue
		}
		if err := o.storeService(sv, byService[sv.ID]); err != nil {
			o.errs = append(o.errs, fmt.Sprintf("service %s:%d: %v", sv.Host.Value, sv.Port, err))
			continue
		}
		o.services[sv.ID] = complete
	}
}

// storeService writes a service as HTTP when its last probe answered, else as a bare port.
//
// OASM can file the answer of one port under another (a probe of 443 that ended on
// http://host:80), so a port the answer does not describe is stored as well: it is open. An
// answer from another host is not stored, since that host may be out of scope.
//
// The address is set only for a host that is one: a name's address can change between syncs,
// and the address is part of the key of a bare port.
func (o *oasmSync) storeService(sv oasmService, technologies []string) error {
	domain, ip := sv.Host.Value, ""
	if sv.Host.Kind == "ip" {
		domain, ip = "", sv.Host.Value
	}
	if h := sv.HTTP; h != nil && !h.Failed && !strings.HasSuffix(h.URL, oasmCutMark) {
		if host, port := httpEndpoint(h.URL); strings.EqualFold(host, sv.Host.Value) {
			_, err := o.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: h.URL, Technologies: technologies, StatusCode: h.StatusCode,
				ContentLength: h.ContentLength, PageTitle: h.Title, IP: ip,
			})
			if err != nil || port == strconv.Itoa(sv.Port) {
				return err
			}
		}
	}
	// A probe that fails today does not turn a known web service into an unknown one.
	known, err := o.assets.HasHTTPService(sv.Host.Value, sv.Port)
	if err != nil || known {
		return err
	}
	_, err = o.assets.UpsertOtherService(db.UpsertOtherServiceReq{
		Domain: domain, IP: ip, Port: sv.Port, ServiceName: oasmUnknownService,
	})
	return err
}

// httpEndpoint returns the host and the effective port of an http(s) URL, or empty strings.
func httpEndpoint(raw string) (host, port string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	return u.Hostname(), cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
}
