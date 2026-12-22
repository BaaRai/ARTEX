package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	mcpUnconfiguredProfilePrefix = "unconfigured: "
	mcpUnconfiguredProfileMsg    = "no administrator runtime profile configured on runner"
)

func isMCPNoRuntimeProfileErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "has no administrator runtime profile")
}

func isMCPUnconfiguredErr(errStr string) bool {
	s := strings.TrimSpace(errStr)
	return strings.HasPrefix(s, mcpUnconfiguredProfilePrefix) ||
		strings.Contains(s, "has no administrator runtime profile")
}

// syncMCPToolCache persists discovered tool metadata to mcp_tools_cache when
// the live tool set differs from the cached rows, so task-scoped stdio MCPs
// (which cannot be discovered on the panel under ARTEX_SANDBOX=required) report
// their real tool count in mcp_status and the UI. Names alone are not enough to
// compare: older rows hold names only, and a changed schema or description must
// be written too.
func syncMCPToolCache(save func(int64, []db.MCPTool) error, serverID int64, cached []db.MCPTool, ts []actool.CoreTool) bool {
	if save == nil || serverID <= 0 {
		return false
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		entry := db.MCPTool{Name: t.Name(), Description: t.Description()}
		if schema := t.InputSchema(); len(schema) > 0 {
			if raw, err := json.Marshal(schema); err == nil {
				entry.Schema = raw
			}
		}
		if len(entry.Schema) == 0 {
			entry.Schema = json.RawMessage(`{}`)
		}
		tools = append(tools, entry)
	}
	if sameMCPToolMetadata(cached, tools) {
		return false
	}
	_ = save(serverID, tools)
	return true
}

// sameMCPToolMetadata compares the complete cached metadata, by name. The
// schema column is JSONB, whose text form differs from json.Marshal output, so
// schemas compare as decoded JSON.
func sameMCPToolMetadata(cached, live []db.MCPTool) bool {
	if len(cached) != len(live) {
		return false
	}
	byName := make(map[string]db.MCPTool, len(cached))
	for _, t := range cached {
		byName[t.Name] = t
	}
	for _, t := range live {
		o, ok := byName[t.Name]
		if !ok || o.Description != t.Description || !sameMCPToolSchema(o.Schema, t.Schema) {
			return false
		}
	}
	return true
}

func sameMCPToolSchema(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	var av, bv any
	if json.Unmarshal(a, &av) != nil || json.Unmarshal(b, &bv) != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

// handleMCPToolsListError records a tools/list error without spamming repeated
// runtime failure logs for stdio MCPs that simply have no administrator runtime
// profile configured on the sandbox runner.
func handleMCPToolsListError(
	m *db.MCPServer,
	err error,
	updateHealth func(int64, bool, string) error,
	logFail func(name, stage string, err error),
	logSkip func(format string, args ...any),
) {
	if m == nil || err == nil {
		return
	}
	if isMCPNoRuntimeProfileErr(err) {
		alreadyUnconfigured := m.LastConnectErr != nil && isMCPUnconfiguredErr(*m.LastConnectErr)
		if !alreadyUnconfigured && logSkip != nil {
			logSkip("[mcp] %s skipped: %s (ARTEX_SANDBOX=required)", m.Name, mcpUnconfiguredProfileMsg)
		}
		if updateHealth != nil {
			_ = updateHealth(m.ID, false, mcpUnconfiguredProfilePrefix+mcpUnconfiguredProfileMsg)
		}
		return
	}
	if logFail != nil {
		logFail(m.Name, "tools/list", err)
	}
	if updateHealth != nil {
		_ = updateHealth(m.ID, false, "tools/list: "+err.Error())
	}
}

type taskMCPClient struct {
	runner        sandbox.MCPRunner
	executor      *agent.SandboxExecutor
	taskID        string
	name          string
	timeout       int
	onUnavailable func(string, error)
	revoked       atomic.Bool
}

func connectTaskMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("task-scoped stdio MCP requires task context (no panel fallback)")
	}
	ex := agent.CurrentSandboxExecutor()
	if ex == nil {
		return nil, fmt.Errorf("MCP runner is not configured")
	}
	r, ok := ex.Runner.(sandbox.MCPRunner)
	if !ok {
		return nil, fmt.Errorf("runner does not support task-scoped stdio MCP")
	}
	timeout := m.TimeoutSeconds * 1000
	if timeout <= 0 {
		timeout = 120000
	}
	if timeout > sandbox.MaxTimeoutMS-10000 {
		timeout = sandbox.MaxTimeoutMS - 10000
	}
	return &taskMCPClient{runner: r, executor: ex, taskID: info.TaskID, name: m.Name, timeout: timeout, onUnavailable: ex.OnUnavailable}, nil
}

// The runner owns the persistent container; an individual agent run cannot
// close a session still used by another agent in the same task.
func (c *taskMCPClient) Close() error { return nil }

// Revoke stops retained tool closures from invoking the runner after the MCP
// server entry has been disabled, deleted, or superseded.
func (c *taskMCPClient) Revoke() error {
	c.revoked.Store(true)
	return nil
}

func (c *taskMCPClient) request(ctx context.Context, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	if c.revoked.Load() {
		return sandbox.MCPResponse{}, errors.New("MCP client has been revoked")
	}
	info, ok := agent.ResolveSandboxRunInfo(ctx)
	if !ok || info.TaskID != c.taskID {
		return sandbox.MCPResponse{}, fmt.Errorf("MCP client cannot cross task boundary")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.timeout)*time.Millisecond)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return sandbox.MCPResponse{}, err
	}
	req.Server, req.TimeoutMS = c.name, c.timeout
	req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, req.PolicyRevision = info.ScopeDomains, info.ScopeCIDRs, info.DenyRules, info.PolicyRevision
	if c.executor != nil {
		req.Capture = c.executor.CaptureState()
	}
	out, err := c.runner.MCP(ctx, c.taskID, req)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if sandbox.IsUnavailable(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && c.onUnavailable != nil {
		c.onUnavailable(c.taskID, err)
	}
	if err == nil && out.Error != "" {
		err = fmt.Errorf("MCP: %s", out.Error)
	}
	return out, err
}

func (c *taskMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	out, err := c.request(ctx, sandbox.MCPRequest{Method: "list"})
	if err != nil {
		return nil, err
	}
	var tools []actool.CoreTool
	seen := map[string]bool{}
	for _, d := range out.Tools {
		if !strings.HasPrefix(d.Name, "mcp__"+c.name+"__") || seen[d.Name] {
			return nil, fmt.Errorf("invalid MCP tool name")
		}
		seen[d.Name] = true
		tools = append(tools, actool.Build(actool.Spec{Name: d.Name, Description: d.Description, Schema: d.Schema,
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.AskUser("call MCP tool " + d.Name + "?")
			},
			Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				out, err := c.request(ctx, sandbox.MCPRequest{Method: "call", Name: d.Name, Input: input})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var result actool.Result
				if json.Unmarshal(out.Result, &result) != nil {
					return actool.Errorf("invalid MCP result"), nil
				}
				result.Extra = nil // remote output never becomes a privileged host message
				return result, nil
			}}))
	}
	return tools, nil
}
