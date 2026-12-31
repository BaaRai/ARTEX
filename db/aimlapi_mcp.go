package db

// AI/ML API hosted MCP server (https://docs.aimlapi.com/quickstart/mcp): a remote
// Streamable HTTP endpoint. It is offered as a disabled preset row, like the
// browser MCP, so it shows up on the MCP page without being wired into any agent
// until the user pastes a key into the Authorization header and enables it.
const (
	aimlapiMCPName = "aimlapi"
	aimlapiMCPURL  = "https://mcp.aimlapi.com/mcp"
	// aimlapiMCPSeededSetting marks the preset as offered once, so a user who
	// deletes the row does not get it back on the next start.
	aimlapiMCPSeededSetting = "aimlapi_mcp_seeded_v1"
)

func (d *DB) seedAimlapiMCP() error {
	return d.seedHostedMCP(aimlapiMCPName, aimlapiMCPURL, aimlapiMCPSeededSetting)
}
