# Task-scoped stdio MCP images for ARTEX (docs/MCP-CONTAINERS.md).
# Build context is the repository root:
#   docker build -f mcp/Dockerfile --target osv-intel     -t artex-mcp-osv:local .
#   docker build -f mcp/Dockerfile --target passive-recon -t artex-mcp-recon:local .
# The runtime base is built from the upstream Dockerfile.mcp-rea runtime target
# (bridge, exec wrapper, Node, Python, uid 10001, no VOLUME):
#   docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:local .

FROM artex-mcp-runtime:local AS osv-intel
COPY mcp/osv-intel/server.py /opt/artex-mcp/osv_intel.py

FROM artex-mcp-runtime:local AS passive-recon
COPY mcp/passive-recon/server.py /opt/artex-mcp/passive_recon.py
