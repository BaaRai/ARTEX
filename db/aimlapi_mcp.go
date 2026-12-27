package db

import "fmt"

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

// seedAimlapiMCP inserts the AI/ML API MCP preset once: http transport, fixed
// URL, empty Authorization header (no key is stored), disabled. An existing row
// with the same name is never touched.
func (d *DB) seedAimlapiMCP() error {
	v, _, err := d.GetSetting(aimlapiMCPSeededSetting)
	if err != nil {
		return fmt.Errorf("seed aimlapi mcp: read marker: %w", err)
	}
	if v == "true" {
		return nil
	}
	marker, err := sealSetting(aimlapiMCPSeededSetting, "true")
	if err != nil {
		return fmt.Errorf("seed aimlapi mcp: %w", err)
	}
	// Insert the row and write the marker in one transaction, so a failed seed
	// never leaves an unmarked preset that would come back after a delete.
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("seed aimlapi mcp: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`
INSERT INTO mcp_servers(name, transport, url, env, enabled)
VALUES ($1, 'http', $2, '{"Authorization":""}', false)
ON CONFLICT (name) DO NOTHING`,
		aimlapiMCPName, aimlapiMCPURL); err != nil {
		return fmt.Errorf("seed aimlapi mcp: %w", err)
	}
	if _, err := tx.Exec(insertSettings+"($1, $2)"+updateSettings, aimlapiMCPSeededSetting, marker); err != nil {
		return fmt.Errorf("seed aimlapi mcp: write marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seed aimlapi mcp: %w", err)
	}
	return nil
}
