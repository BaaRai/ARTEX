package db

// Anubis Router hosted MCP server (https://anubisrouter.com/muse): a remote
// Streamable HTTP endpoint whose tools put a question or a piece of code to
// another model. It is offered as a disabled preset row, like the AI/ML API one,
// so nothing reaches it until the user pastes a key into the Authorization
// header and enables it.
const (
	anubisrouterMCPName          = "anubisrouter"
	anubisrouterMCPURL           = "https://api.anubisrouter.com/mcp"
	anubisrouterMCPSeededSetting = "anubisrouter_mcp_seeded_v1"
)

func (d *DB) seedAnubisrouterMCP() error {
	return d.seedHostedMCP(anubisrouterMCPName, anubisrouterMCPURL, anubisrouterMCPSeededSetting)
}
