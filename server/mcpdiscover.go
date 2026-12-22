package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// errMCPDiscoverySuperseded reports a discovery whose result was discarded
// because the stored configuration changed while it ran.
var errMCPDiscoverySuperseded = errors.New("mcp configuration changed during discovery; result discarded")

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
// Background discovery honors an operator withdrawal: when the stored row was
// deleted or disabled before this work ran, nothing connects and configured
// headers are not sent.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	return s.discoverAndCacheMCPRow(ctx, m, true)
}

// discoverAndCacheMCPExplicit is discovery requested directly by an operator
// (Refresh): a disabled row may still be refreshed, but a deleted one is not
// recreated from the caller's submitted copy.
func (s *Server) discoverAndCacheMCPExplicit(ctx context.Context, m *db.MCPServer) error {
	return s.discoverAndCacheMCPRow(ctx, m, false)
}

func (s *Server) discoverAndCacheMCPRow(ctx context.Context, m *db.MCPServer, requireEnabled bool) error {
	if m == nil {
		return fmt.Errorf("cannot discover a nil MCP server")
	}
	// Connect with the persisted configuration (its timeout and revision), not
	// the possibly-unsaved object a caller built from a partial save payload:
	// an omitted timeout is stored as the default, and the revision fence
	// below needs the stored updated_at. A row that no longer exists is never
	// replaced by that caller copy.
	snapAllGen := s.activeMCP.SnapshotAllGen()
	if m.ID != 0 {
		stored, err := s.loadMCPServer(ctx, m.ID)
		if err != nil {
			return fmt.Errorf("reload mcp %d before discovery: %w", m.ID, err)
		}
		if stored == nil {
			log.Printf("[mcp] %s was deleted before discovery started; not connecting", m.Name)
			return errMCPDiscoverySuperseded
		}
		if requireEnabled && !stored.Enabled {
			log.Printf("[mcp] %s was disabled before discovery started; not connecting", stored.Name)
			return errMCPDiscoverySuperseded
		}
		m = stored
	}
	if sandboxBlocksStdioMCP(m) {
		return fmt.Errorf("stdio MCP servers are not started on the panel while ARTEX_SANDBOX=required; configure an administrator MCP runtime profile on the runner; discovery takes place in a task")
	}
	setupCtx, doneSetup, setupOK := s.activeMCP.WatchSetup(ctx, m.ID, m.UpdatedAt, snapAllGen)
	if !setupOK {
		log.Printf("[mcp] %s was withdrawn before discovery started; not connecting", m.Name)
		return errMCPDiscoverySuperseded
	}
	cl, err := connectMCP(setupCtx, m, s.execPriv)
	doneSetup()
	if err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) && !s.activeMCP.IsStale(m.ID, m.UpdatedAt, snapAllGen) {
			s.recordMCPDiscoveryHealth(m, false, err.Error())
		}
		return err
	}
	unregister, registered := s.activeMCP.Register(m.ID, m.UpdatedAt, snapAllGen, cl)
	if !registered {
		return errMCPDiscoverySuperseded
	}
	defer func() {
		unregister()
		_ = cl.Close()
	}()
	ts, err := cl.Tools(ctx)
	if err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) && !s.activeMCP.IsStale(m.ID, m.UpdatedAt, snapAllGen) {
			s.recordMCPDiscoveryHealth(m, false, err.Error())
		}
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		entry := db.MCPTool{Name: t.Name(), Description: t.Description()}
		// Keep the input schema the server returned: the detail UI shows it
		// without waiting for an agent run.
		if schema := t.InputSchema(); len(schema) > 0 {
			if raw, merr := json.Marshal(schema); merr == nil {
				entry.Schema = raw
			}
		}
		if len(entry.Schema) == 0 {
			entry.Schema = json.RawMessage(`{}`)
		}
		tools = append(tools, entry)
	}
	// Health and tool cache publish in one revision-fenced transaction: an
	// edit that landed while discovery ran (which also resets the cache)
	// makes the fence miss, and nothing stale is written under the new
	// configuration. An unsaved caller object (no revision) falls back to
	// the configuration comparison before the unfenced writes.
	if m.UpdatedAt.IsZero() {
		if !s.mcpStillConfigured(m) {
			log.Printf("[mcp] %s changed while discovery ran; discarding its result", m.Name)
			return errMCPDiscoverySuperseded
		}
		if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
			return err
		}
		_ = s.m.pg.UpdateMCPHealth(m.ID, true, "")
	} else {
		applied, perr := s.m.pg.PublishMCPDiscovery(m.ID, m.UpdatedAt, tools)
		if perr != nil {
			return perr
		}
		if !applied {
			log.Printf("[mcp] %s changed while discovery ran; discarding its result", m.Name)
			return errMCPDiscoverySuperseded
		}
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// loadMCPServer returns the stored row with id, or nil when none exists. An
// error means the list could not be read, which is distinct from a deleted row.
func (s *Server) loadMCPServer(ctx context.Context, id int64) (*db.MCPServer, error) {
	if s == nil || s.m == nil || s.m.pg == nil || id == 0 {
		return nil, nil
	}
	servers, err := s.m.pg.ListMCPContext(ctx)
	if err != nil {
		return nil, err
	}
	for _, stored := range servers {
		if stored.ID == id {
			return stored, nil
		}
	}
	return nil, nil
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
	return a.Name == b.Name && sameMCPConnectionConfig(a, b)
}

// sameMCPConnectionConfig compares the connection-affecting fields (everything
// but the display name). An unset timeout reads as the persisted default, so a
// save payload that omitted it still compares equal to the stored row.
func sameMCPConnectionConfig(a, b *db.MCPServer) bool {
	return a.Transport == b.Transport && a.Command == b.Command &&
		a.URL == b.URL && canonicalMCPArgs(a.Args) == canonicalMCPArgs(b.Args) &&
		canonicalMCPEnv(a.Env) == canonicalMCPEnv(b.Env) &&
		a.CACert == b.CACert && a.Insecure == b.Insecure &&
		mcpTimeoutOrDefault(a.TimeoutSeconds) == mcpTimeoutOrDefault(b.TimeoutSeconds)
}

func mcpTimeoutOrDefault(v int) int {
	if v <= 0 {
		return 120
	}
	return v
}

// recordMCPDiscoveryHealth writes a discovery outcome only for the
// configuration that produced it.
func (s *Server) recordMCPDiscoveryHealth(m *db.MCPServer, ok bool, msg string) {
	if !m.UpdatedAt.IsZero() {
		// The fenced write is authoritative; a miss means the configuration
		// moved on while discovery ran.
		applied, err := s.m.pg.UpdateMCPHealthAt(m.ID, m.UpdatedAt, ok, msg)
		if err != nil {
			log.Printf("[mcp] %s: could not record discovery health: %v", m.Name, err)
		} else if !applied {
			log.Printf("[mcp] %s changed while discovery ran; its outcome is not recorded", m.Name)
		}
		return
	}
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
	if s.ctx.Err() != nil {
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if s.ctx.Err() != nil {
			return
		}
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
