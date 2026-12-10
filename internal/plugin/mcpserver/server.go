// Package mcpserver implements the server side of the Model Context Protocol
// (MCP): JSON-RPC 2.0 framing over stdio or Streamable HTTP, the initialize
// handshake, tools/list and tools/call. It is dependency-free on purpose so
// the plugin binary needs no external MCP SDK.
package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

// LatestProtocolVersion is what the server advertises when the client asks
// for a version it does not know.
const LatestProtocolVersion = "2025-11-25"

var supportedProtocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// Tool is one MCP tool: a JSON-Schema input and a handler returning text.
type Tool struct {
	Name        string
	Title       string
	Description string
	Schema      map[string]any
	ReadOnly    bool
	Destructive bool
	Idempotent  bool
	OpenWorld   bool
	Handler     func(ctx context.Context, args json.RawMessage) (string, error)
}

func (t Tool) annotations() map[string]any {
	return map[string]any{
		"title":           t.Title,
		"readOnlyHint":    t.ReadOnly,
		"destructiveHint": t.Destructive,
		"idempotentHint":  t.Idempotent,
		"openWorldHint":   t.OpenWorld,
	}
}

// Server is a set of MCP tools plus their protocol metadata.
type Server struct {
	Name         string
	Version      string
	Instructions string
	Logger       *slog.Logger
	tools        []Tool
	byName       map[string]Tool
}

// New builds a server. Later duplicates of a tool name are ignored.
func New(name, version string, tools []Tool) *Server {
	s := &Server{Name: name, Version: version, byName: map[string]Tool{}}
	for _, t := range tools {
		if _, dup := s.byName[t.Name]; dup {
			continue
		}
		s.tools = append(s.tools, t)
		s.byName[t.Name] = t
	}
	return s
}

// Tools returns the registered tools in registration order.
func (s *Server) Tools() []Tool { return s.tools }

// --- JSON-RPC types ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func errResp(code int, msg string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: code, Message: msg}}
}

// handle processes one JSON-RPC frame and returns the response, or nil for
// notifications and responses to server-initiated requests.
func (s *Server) handle(ctx context.Context, frame []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(frame, &req); err != nil {
		return errResp(-32700, "parse error: "+err.Error())
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return errResp(-32600, "invalid request")
	}
	isNotification := len(req.ID) == 0
	resp := s.dispatch(ctx, req)
	if isNotification {
		return nil
	}
	if resp == nil {
		resp = &rpcResponse{JSONRPC: "2.0", Result: struct{}{}}
	}
	resp.ID = req.ID
	return resp
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) *rpcResponse {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params)
	case "notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed":
		return nil
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", Result: struct{}{}}
	case "tools/list":
		return s.listTools()
	case "tools/call":
		return s.callTool(ctx, req.Params)
	case "resources/list":
		return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{"resources": []any{}}}
	case "resources/templates/list":
		return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{"resourceTemplates": []any{}}}
	case "prompts/list":
		return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{"prompts": []any{}}}
	default:
		return errResp(-32601, "method not found: "+req.Method)
	}
}

func (s *Server) initialize(params json.RawMessage) *rpcResponse {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := LatestProtocolVersion
	for _, v := range supportedProtocolVersions {
		if p.ProtocolVersion == v {
			version = v
			break
		}
	}
	result := map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
	}
	if s.Instructions != "" {
		result["instructions"] = s.Instructions
	}
	return &rpcResponse{JSONRPC: "2.0", Result: result}
}

func (s *Server) listTools() *rpcResponse {
	out := make([]map[string]any, 0, len(s.tools))
	for _, t := range s.tools {
		m := map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.Schema,
			"annotations": t.annotations(),
		}
		if t.Title != "" {
			m["title"] = t.Title
		}
		out = append(out, m)
	}
	return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{"tools": out}}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) *rpcResponse {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return errResp(-32602, "invalid params: "+err.Error())
	}
	t, ok := s.byName[p.Name]
	if !ok {
		return errResp(-32602, "unknown tool: "+p.Name)
	}
	if len(p.Arguments) == 0 {
		p.Arguments = json.RawMessage("{}")
	}
	text, err := t.Handler(ctx, p.Arguments)
	if err != nil {
		// Tool failures are results with isError, not protocol errors, so the
		// model can read the message and recover.
		return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": "Error: " + err.Error()}},
			"isError": true,
		}}
	}
	return &rpcResponse{JSONRPC: "2.0", Result: map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": false,
	}}
}

// --- stdio transport ---

// ServeStdio reads newline-delimited JSON-RPC frames from in and writes
// responses to out until in reaches EOF or ctx is cancelled.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 1<<20)
	enc := json.NewEncoder(out)
	var mu sync.Mutex // handlers may write from several goroutines in HTTP mode; stdio is sequential
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			resp := s.handle(ctx, bytes.TrimSpace(line))
			if resp != nil {
				mu.Lock()
				werr := enc.Encode(resp)
				mu.Unlock()
				if werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

// ToolError formats a handler failure the way tool results expect.
func ToolError(format string, args ...any) error { return fmt.Errorf(format, args...) }
