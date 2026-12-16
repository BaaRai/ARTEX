package server

import "net/http"

// sourceRepoURL is the public fork repository that carries this build's
// complete corresponding source. AGPL §13 requires that users who interact
// with a remotely-deployed modified version are offered the source it was
// built from, so this endpoint is public (no session) and cheap enough to
// answer on every request.
const sourceRepoURL = "https://github.com/Architect8989/ARTEX-RHODAWKAI"

// sourceInfo is the JSON body served by GET /api/version/source.
type sourceInfo struct {
	Repo    string `json:"repo"`
	License string `json:"license"`
	Commit  string `json:"commit"`
}

// GET /api/version/source — AGPL §13 source disclosure. Reports the fork
// repository, the license of the combined work, and the commit the binary was
// built from: the -ldflags-injected BuildCommit when present, else the VCS
// stamp Go embeds for local builds (the same fallback /api/health uses).
func (s *Server) versionSource(w http.ResponseWriter, r *http.Request) {
	commit := BuildCommit
	if commit == "" {
		commit = currentBuildInfo(BuildVersion, "").Commit
	}
	if commit == "" {
		commit = "unknown"
	}
	writeJSON(w, http.StatusOK, sourceInfo{
		Repo:    sourceRepoURL,
		License: "AGPL-3.0",
		Commit:  commit,
	})
}
