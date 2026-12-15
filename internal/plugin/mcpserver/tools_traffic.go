package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

// Deps is everything the tool layer needs from the plugin runtime.
type Deps struct {
	DataDir string
	Traffic *traffic.Traffic
	Store   *store.Store
	// ProxyEnabled reports whether this process is running the recording proxy.
	ProxyEnabled bool
	// AllowReplay registers request_send (the three-gate request sender).
	// It stays off unless the operator started the plugin with --enable-replay.
	AllowReplay bool
}

// BuildTools returns the full MCP tool set: traffic analysis (A), project and
// scope compliance (B), asset coverage memory (C), evidence and SRC reports
// (D), and the opt-in gated request sender.
func BuildTools(d Deps) []Tool {
	var out []Tool
	out = append(out, trafficTools(d)...)
	out = append(out, stateTools(d)...)
	out = append(out, findingTools(d)...)
	if d.AllowReplay {
		out = append(out, sendTools(d)...)
	}
	return out
}

// --- schema helpers ---

func obj(props map[string]any, required ...string) map[string]any {
	if props == nil {
		// Strict JSON Schema validators reject "properties": null; an empty
		// object is the correct shape for a no-argument tool.
		props = map[string]any{}
	}
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolp(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
func enum(desc string, values ...string) map[string]any {
	anyVals := make([]any, len(values))
	for i, v := range values {
		anyVals[i] = v
	}
	return map[string]any{"type": "string", "enum": anyVals, "description": desc}
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	return json.Unmarshal(raw, v)
}

func jsonText(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return string(b), err
}

// truncateUTF8 cuts s to at most max bytes without splitting a rune.
func truncateUTF8(s string, max int) (string, bool) {
	if max <= 0 || len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// --- group A: proxy and passive traffic analysis ---

func trafficTools(d Deps) []Tool {
	tr := d.Traffic
	return []Tool{
		{
			Name:     "proxy_status",
			Title:    "Proxy status",
			ReadOnly: true, Idempotent: true,
			Description: "Report the recording proxy's listen address, the MITM CA certificate path browsers must trust, " +
				"how many exchanges/hosts are recorded, the active SRC project and the plugin data directory.",
			Schema: obj(nil),
			Handler: func(ctx context.Context, _ json.RawMessage) (string, error) {
				count, err := tr.Count()
				if err != nil {
					return "", err
				}
				hosts, err := tr.Hosts()
				if err != nil {
					return "", err
				}
				active := ""
				if p, err := d.Store.ActiveProject(); err == nil {
					active = p.Name
				}
				proxyAddr := ""
				if d.ProxyEnabled {
					proxyAddr = tr.ProxyAddr()
				}
				return jsonText(map[string]any{
					"proxy_addr":     proxyAddr,
					"proxy_enabled":  d.ProxyEnabled,
					"ca_cert_path":   tr.CACertPath(),
					"exchanges":      count,
					"hosts":          len(hosts),
					"active_project": active,
					"data_dir":       d.DataDir,
					"hint": "Point the browser at proxy_addr and trust ca_cert_path. " +
						"Recorded traffic is analysed only; the plugin never sends requests to targets on its own.",
				})
			},
		},
		{
			Name:     "traffic_hosts",
			Title:    "Traffic hosts",
			ReadOnly: true, Idempotent: true,
			Description: "List recorded hosts with exchange counts, most recent activity first. Use it to find the " +
				"target's business domains before searching.",
			Schema: obj(nil),
			Handler: func(ctx context.Context, _ json.RawMessage) (string, error) {
				hosts, err := tr.Hosts()
				if err != nil {
					return "", err
				}
				return jsonText(map[string]any{"hosts": hosts})
			},
		},
		{
			Name:     "traffic_search",
			Title:    "Search traffic",
			ReadOnly: true, Idempotent: true,
			Description: "Search recorded exchanges by host / method / status / path / full-text content and page through " +
				"the metadata (never bodies). Returns compact rows: id, ts, method, url, status, content_type, resp_len. " +
				"Follow up with traffic_get for headers and bodies of one exchange.",
			Schema: obj(map[string]any{
				"host":          str("host filter, e.g. 'api.example.com' or 'example.com:8080'"),
				"method":        str("exact HTTP method, e.g. GET"),
				"status":        str("exact status code ('404') or class bucket ('4xx')"),
				"path":          str("URL template substring, e.g. /api/user"),
				"query":         str("broad search box: matches metadata columns and captured text"),
				"fts_query":     str("full-text search over captured request/response text (>= 3 chars)"),
				"body_contains": str("same as fts_query, kept for compatibility"),
				"content_type":  str("post-filter on response content type substring, e.g. json"),
				"min_resp_len":  intp("minimum response size in bytes"),
				"max_resp_len":  intp("maximum response size in bytes"),
				"sort":          enum("sort column", "ts", "status", "resp_len"),
				"order":         enum("sort direction", "asc", "desc"),
				"page":          intp("page number starting at 0 (default 0)"),
				"size":          intp("page size, default 20, max 200"),
			}),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Host         string `json:"host"`
					Method       string `json:"method"`
					Status       string `json:"status"`
					Path         string `json:"path"`
					Query        string `json:"query"`
					FTSQuery     string `json:"fts_query"`
					BodyContains string `json:"body_contains"`
					ContentType  string `json:"content_type"`
					MinRespLen   *int64 `json:"min_resp_len"`
					MaxRespLen   *int64 `json:"max_resp_len"`
					Sort         string `json:"sort"`
					Order        string `json:"order"`
					Page         int    `json:"page"`
					Size         int    `json:"size"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				q := traffic.PageQuery{
					Host: a.Host, Method: a.Method, Status: a.Status, Path: a.Path,
					Query: a.Query, Sort: a.Sort, Order: a.Order,
					RespMin: -1, RespMax: -1,
				}
				if a.FTSQuery != "" {
					q.Body = a.FTSQuery
				} else if a.BodyContains != "" {
					q.Body = a.BodyContains
				}
				if a.MinRespLen != nil {
					q.RespMin = *a.MinRespLen
				}
				if a.MaxRespLen != nil {
					q.RespMax = *a.MaxRespLen
				}
				if a.Page < 0 {
					a.Page = 0
				}
				if a.Size <= 0 {
					a.Size = 20
				}
				if a.Size > 200 {
					a.Size = 200
				}
				rows, total, err := tr.Page(q, a.Page, a.Size)
				if err != nil {
					return "", err
				}
				type row struct {
					ID          string `json:"id"`
					TS          int64  `json:"ts"`
					Method      string `json:"method"`
					URL         string `json:"url"`
					Status      int    `json:"status"`
					ContentType string `json:"content_type,omitempty"`
					RespLen     int    `json:"resp_len"`
					Path        string `json:"path,omitempty"`
					Template    string `json:"url_template,omitempty"`
				}
				items := make([]row, 0, len(rows))
				for _, r := range rows {
					if a.ContentType != "" && !strings.Contains(strings.ToLower(r.ContentType), strings.ToLower(a.ContentType)) {
						continue
					}
					items = append(items, row{ID: r.ID, TS: r.TS, Method: r.Method, URL: r.URL, Status: r.Status,
						ContentType: r.ContentType, RespLen: r.RespLen, Path: r.Path, Template: r.URLTemplate})
				}
				out := map[string]any{"total": total, "page": a.Page, "size": a.Size, "items": items}
				if a.ContentType != "" {
					out["note"] = "items were also post-filtered by content_type; total counts before that filter"
				}
				return jsonText(out)
			},
		},
		{
			Name:     "traffic_get",
			Title:    "Get exchange",
			ReadOnly: true, Idempotent: true,
			Description: "Read one exchange's request and response (headers plus body) by id. Bodies are truncated at " +
				"max_chars; spilled bodies are indicated and can be fetched with traffic_blob.",
			Schema: obj(map[string]any{
				"id":        str("exchange id from traffic_search"),
				"max_chars": intp("per-side character cap, default 20000, max 200000"),
			}, "id"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					ID       string `json:"id"`
					MaxChars int    `json:"max_chars"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if strings.TrimSpace(a.ID) == "" {
					return "", fmt.Errorf("id is required")
				}
				if a.MaxChars <= 0 {
					a.MaxChars = 20000
				}
				if a.MaxChars > 200000 {
					a.MaxChars = 200000
				}
				meta, err := tr.Meta(a.ID)
				if err != nil {
					return "", err
				}
				req, resp, err := tr.Get(a.ID)
				if err != nil {
					return "", err
				}
				req, reqCut := truncateUTF8(req, a.MaxChars)
				resp, respCut := truncateUTF8(resp, a.MaxChars)
				var b strings.Builder
				fmt.Fprintf(&b, "=== EXCHANGE %s ===\n%s %s\nstatus=%d content_type=%s resp_len=%d ts=%d\n\n",
					meta.ID, meta.Method, meta.URL, meta.Status, meta.ContentType, meta.RespLen, meta.TS)
				b.WriteString("=== REQUEST ===\n")
				b.WriteString(req)
				if reqCut {
					b.WriteString("\n…[truncated; raise max_chars]")
				}
				b.WriteString("\n\n=== RESPONSE ===\n")
				b.WriteString(resp)
				if respCut {
					b.WriteString("\n…[truncated; raise max_chars or use traffic_blob for spilled bodies]")
				}
				return b.String(), nil
			},
		},
		{
			Name:     "traffic_blob",
			Title:    "Read spilled body",
			ReadOnly: true, Idempotent: true,
			Description: "Read a spilled request/response body by blob hash in chunks. The hash appears in traffic_get " +
				"output as '@blob sha256:<hash>'. Returns text when the chunk is valid UTF-8, base64 otherwise.",
			Schema: obj(map[string]any{
				"hash":   str("blob hash from traffic_get ('@blob sha256:<hash>')"),
				"offset": intp("byte offset, default 0"),
				"length": intp("bytes to read, default 65536, max 1048576"),
			}, "hash"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Hash   string `json:"hash"`
					Offset int64  `json:"offset"`
					Length int64  `json:"length"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if a.Length <= 0 {
					a.Length = 65536
				}
				if a.Length > 1<<20 {
					a.Length = 1 << 20
				}
				if a.Offset < 0 {
					a.Offset = 0
				}
				data, total, err := tr.BlobRange(a.Hash, a.Offset, a.Length)
				if err != nil {
					return "", err
				}
				next := a.Offset + int64(len(data))
				out := map[string]any{"offset": a.Offset, "length": len(data), "total": total, "next_offset": next, "done": next >= total}
				if utf8.Valid(data) {
					out["encoding"] = "utf8"
					out["data"] = string(data)
				} else {
					out["encoding"] = "base64"
					out["data"] = base64.StdEncoding.EncodeToString(data)
				}
				return jsonText(out)
			},
		},
		{
			Name:     "traffic_messages",
			Title:    "Stream messages",
			ReadOnly: true, Idempotent: true,
			Description: "Read WebSocket / SSE message frames of a streamed exchange, paged by offset.",
			Schema: obj(map[string]any{
				"exchange_id": str("exchange id from traffic_search"),
				"offset":      intp("message offset, default 0"),
				"limit":       intp("page size, default 50, max 500"),
				"direction":   enum("optional filter", "client_to_server", "server_to_client"),
			}, "exchange_id"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					ExchangeID string `json:"exchange_id"`
					Offset     int    `json:"offset"`
					Limit      int    `json:"limit"`
					Direction  string `json:"direction"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if a.Limit <= 0 {
					a.Limit = 50
				}
				if a.Limit > 500 {
					a.Limit = 500
				}
				var (
					msgs  []traffic.StreamMessage
					total int
					err   error
				)
				if a.Direction != "" {
					msgs, total, err = tr.StreamMessagesByDirection(a.ExchangeID, a.Direction, a.Offset, a.Limit)
				} else {
					msgs, total, err = tr.StreamMessages(a.ExchangeID, a.Offset, a.Limit)
				}
				if err != nil {
					return "", err
				}
				return jsonText(map[string]any{"total": total, "offset": a.Offset, "messages": msgs})
			},
		},
		{
			Name:  "traffic_import_har",
			Title: "Import HAR",
			Description: "Import a browser-exported .har file into the traffic store, so manual browsing can be analysed " +
				"without attaching the proxy. Re-importing the same HAR is idempotent.",
			Schema: obj(map[string]any{
				"path":        str("path to the .har file"),
				"max_entries": intp("cap on imported entries (0 = package default)"),
			}, "path"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Path       string `json:"path"`
					MaxEntries int    `json:"max_entries"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				b, err := os.ReadFile(a.Path)
				if err != nil {
					return "", err
				}
				res, err := tr.ImportHAR(b, traffic.HARImportOptions{MaxEntries: a.MaxEntries})
				if err != nil {
					return "", err
				}
				return jsonText(res)
			},
		},
		{
			Name:     "traffic_export_har",
			Title:    "Export HAR",
			ReadOnly: true, Idempotent: true,
			Description: "Export matching recorded traffic to a .har file for archiving or sharing. Filters use the same " +
				"fields as traffic_search. Returns the written path and export counts.",
			Schema: obj(map[string]any{
				"path":        str("output .har path"),
				"host":        str("host filter"),
				"method":      str("exact HTTP method"),
				"status":      str("status code or bucket"),
				"url_path":    str("URL template substring"),
				"query":       str("broad metadata/text search"),
				"max_entries": intp("cap on exported entries (0 = package default)"),
			}, "path"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Path       string `json:"path"`
					Host       string `json:"host"`
					Method     string `json:"method"`
					Status     string `json:"status"`
					PathF      string `json:"url_path"`
					Query      string `json:"query"`
					MaxEntries int    `json:"max_entries"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if strings.TrimSpace(a.Path) == "" {
					return "", fmt.Errorf("path is required")
				}
				h, meta, err := tr.ExportHAR(traffic.PageQuery{
					Host: a.Host, Method: a.Method, Status: a.Status, Path: a.PathF, Query: a.Query,
					RespMin: -1, RespMax: -1,
				}, traffic.HARExportOptions{MaxEntries: a.MaxEntries})
				if err != nil {
					return "", err
				}
				b, err := json.Marshal(h)
				if err != nil {
					return "", err
				}
				if err := os.MkdirAll(filepath.Dir(a.Path), 0o755); err != nil {
					return "", err
				}
				if err := os.WriteFile(a.Path, b, 0o600); err != nil {
					return "", err
				}
				return jsonText(map[string]any{
					"path": a.Path, "bytes": len(b),
					"exported": meta.Exported, "total_matched": meta.TotalMatched,
					"raw_bytes": meta.TotalBytes, "truncated": meta.Truncated, "truncated_reason": meta.TruncatedReason,
				})
			},
		},
	}
}
