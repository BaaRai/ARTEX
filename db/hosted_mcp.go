package db

import "fmt"

// seedHostedMCP inserts the preset row of a vendor's hosted MCP server once: http
// transport, fixed URL, empty Authorization header (no key is stored), disabled.
// An existing row with the same name is never touched. seededSetting marks the
// preset as offered, so a user who deletes the row does not get it back on the
// next start.
func (d *DB) seedHostedMCP(name, url, seededSetting string) error {
	v, _, err := d.GetSetting(seededSetting)
	if err != nil {
		return fmt.Errorf("seed %s mcp: read marker: %w", name, err)
	}
	if v == "true" {
		return nil
	}
	marker, err := sealSetting(seededSetting, "true")
	if err != nil {
		return fmt.Errorf("seed %s mcp: %w", name, err)
	}
	// Insert the row and write the marker in one transaction, so a failed seed
	// never leaves an unmarked preset that would come back after a delete.
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("seed %s mcp: %w", name, err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`
INSERT INTO mcp_servers(name, transport, url, env, enabled)
VALUES ($1, 'http', $2, '{"Authorization":""}', false)
ON CONFLICT (name) DO NOTHING`,
		name, url); err != nil {
		return fmt.Errorf("seed %s mcp: %w", name, err)
	}
	if _, err := tx.Exec(insertSettings+"($1, $2)"+updateSettings, seededSetting, marker); err != nil {
		return fmt.Errorf("seed %s mcp: write marker: %w", name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seed %s mcp: %w", name, err)
	}
	return nil
}
