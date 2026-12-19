package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// mcpConnectTimeout bounds one MCP handshake or tool listing during a run, so
// one hung server cannot wedge a worker slot.
const mcpConnectTimeout = 60 * time.Second

// connectMCP dials one MCP server per its transport. Callers must Close the client.
// Remote HTTP/SSE MCP is dialled by the panel, outside the task egress proxy
// (documented trust boundary: docs/MCP-CONTAINERS.md "Remote HTTP/SSE MCP and
// task egress"); the mcphttp SSRF dial guard still applies. Task-scoped stdio
// MCP goes through the runner and does inherit the task egress proxy.
func connectMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if sandboxBlocksStdioMCP(m) {
		return connectTaskMCP(ctx, m)
	}
	switch m.Transport {
	case "stdio":
		return connectLocalStdioMCP(ctx, m, priv)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.NewWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), mcpOptions(m))
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSEWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), mcpOptions(m))
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// mcpOptions maps the stored MCP row onto the client's TLS/timeout options.
func mcpOptions(m *db.MCPServer) mcphttp.Options {
	return mcphttp.Options{Insecure: m.Insecure, TimeoutSeconds: m.TimeoutSeconds, CACert: m.CACert}
}

// sandboxBlocksStdioMCP reports whether this stdio MCP must not run on the
// panel. In ARTEX_SANDBOX=required the panel never starts agent-controlled
// local processes: task stdio calls go to the runner; global discovery has no
// task workspace and stays refused. HTTP and SSE are platform-owned transports and
// keep their existing checks.
func sandboxBlocksStdioMCP(m *db.MCPServer) bool {
	return agent.SandboxRequired() && (m.Transport == "" || m.Transport == "stdio")
}

// connectPreparedSharedBrowserMCP is the sole exception to the required-mode
// panel stdio ban. It accepts only the seeded Playwright MCP after its arguments
// have been rewritten to an authenticated loopback CDP endpoint by
// prepareSharedBrowserMCP. Browser calls are still wrapped by sharedBrowserTool,
// which applies task-scope checks and the shared-browser operator gate.
func connectPreparedSharedBrowserMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if !isPreparedSharedBrowserMCP(m) {
		return nil, fmt.Errorf("refusing to start a panel shared-browser MCP without its authenticated loopback CDP endpoint")
	}
	return connectLocalStdioMCP(ctx, m, priv)
}

// connectLocalStdioMCP starts an explicitly selected stdio MCP under the
// configured executor identity. Ordinary calls reach this only outside
// required sandbox mode; the prepared shared-browser path is separately
// allowlisted above.
func connectLocalStdioMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	if m == nil || m.Command == "" {
		return nil, fmt.Errorf("stdio transport is missing a command")
	}
	command, args, err := execDropCommand(priv, m.Command, jsonStrSlice(m.Args))
	if err != nil {
		return nil, err
	}
	return mcp.NewStdioClient(ctx, m.Name, command, withExecKeep(priv, jsonStrMap(m.Env)), args...)
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	if sandboxBlocksStdioMCP(m) {
		return fmt.Errorf("stdio MCP servers are not started on the panel while ARTEX_SANDBOX=required; configure an administrator MCP runtime profile on the runner; discovery takes place in a task")
	}
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		s.recordMCPDiscoveryHealth(m, false, err.Error())
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		s.recordMCPDiscoveryHealth(m, false, err.Error())
		return err
	}
	// A detached discovery can outlive an operator edit, which clears the
	// cache. Its result belongs to the endpoint it connected with, so write
	// nothing when the stored configuration has moved on.
	if !s.mcpStillConfigured(m) {
		log.Printf("[mcp] %s changed while discovery ran; discarding its result", m.Name)
		return nil
	}
	_ = s.m.pg.UpdateMCPHealth(m.ID, true, "")
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// mcpStillConfigured reports whether the stored row still has the configuration
// this discovery connected with (endpoint, credentials, transport options). An
// unreadable list counts as changed: no stale write without proof of the
// current configuration.
func (s *Server) mcpStillConfigured(m *db.MCPServer) bool {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return false
	}
	for _, stored := range servers {
		if stored.ID != m.ID {
			continue
		}
		return sameMCPConfig(stored, m)
	}
	return false // deleted
}

// sameMCPConfig compares every field that decides what a discovery connects to.
func sameMCPConfig(a, b *db.MCPServer) bool {
	return a.Name == b.Name && a.Transport == b.Transport && a.Command == b.Command &&
		a.URL == b.URL && canonicalMCPArgs(a.Args) == canonicalMCPArgs(b.Args) &&
		canonicalMCPArgs(a.Env) == canonicalMCPArgs(b.Env) &&
		a.CACert == b.CACert && a.Insecure == b.Insecure && a.TimeoutSeconds == b.TimeoutSeconds
}

// recordMCPDiscoveryHealth writes a discovery outcome only for the
// configuration that produced it.
func (s *Server) recordMCPDiscoveryHealth(m *db.MCPServer, ok bool, msg string) {
	if !s.mcpStillConfigured(m) {
		log.Printf("[mcp] %s changed while discovery ran; its outcome is not recorded", m.Name)
		return
	}
	_ = s.m.pg.UpdateMCPHealth(m.ID, ok, msg)
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 || sandboxBlocksStdioMCP(m) {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
}
