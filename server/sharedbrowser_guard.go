package server

import (
	"net/url"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// isPreparedSharedBrowserMCP reports whether the row is the known Playwright
// browser MCP pointed at the per-run authenticated CDP proxy. Requiring a
// loopback endpoint prevents this exception from becoming a general stdio
// escape hatch in ARTEX_SANDBOX=required mode.
func isPreparedSharedBrowserMCP(m *db.MCPServer) bool {
	if !isSharedBrowserMCP(m) {
		return false
	}
	args := jsonStrSlice(m.Args)
	for i := 0; i < len(args); i++ {
		endpoint := ""
		if args[i] == "--cdp-endpoint" && i+1 < len(args) {
			i++
			endpoint = args[i]
		} else if v, ok := strings.CutPrefix(args[i], "--cdp-endpoint="); ok {
			endpoint = v
		}
		if endpoint == "" {
			continue
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "ws" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		return len(parts) == 4 && parts[0] == "cdp" && parts[1] != "" && parts[2] == "devtools" && parts[3] == "browser"
	}
	return false
}

// sanitizeProfileScope restricts a profile scope segment to [A-Za-z0-9_-]
// (max 64 bytes) so untrusted session IDs can never traverse out of ProfileDir.
func sanitizeProfileScope(in string) string {
	var b strings.Builder
	for i := 0; i < len(in) && b.Len() < 64; i++ {
		c := in[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		return "default"
	}
	return out
}

func blockedSharedBrowserTool(name string) bool {
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	switch name {
	case "browser_run_code_unsafe", "browser_file_upload", "browser_drop":
		return true
	}
	return false
}

func filterSharedBrowserTools(tools []actool.CoreTool) []actool.CoreTool {
	return slices.DeleteFunc(tools, func(t actool.CoreTool) bool { return blockedSharedBrowserTool(t.Name()) })
}
