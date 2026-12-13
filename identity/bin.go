// Package identity carries the engagement face from the task identity down to
// the worker bins. The emitter side (intercept.IdentityEnvFor) ships the face as
// ARTEX_IDENTITY_* env vars; sandbox.FilterPanelEnv keeps exactly those through
// its ARTEX_* ban; this package turns the env into per-bin argv flags for the
// shims the worker PATH resolves by tool name. See
// docs/superpowers/specs/2026-12-13-artex-identity-chain-design.md.
package identity

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
)

const (
	// EnvIdentityUserAgent and EnvIdentityOrigins are the env names the lane
	// emits and the shims read. They are the only ARTEX_* names that survive
	// sandbox.FilterPanelEnv (see the allowlist there).
	EnvIdentityUserAgent = "ARTEX_IDENTITY_USER_AGENT"
	EnvIdentityOrigins   = "ARTEX_IDENTITY_ORIGINS"
)

// listFileCap bounds the `-l hosts.txt` heuristic: bigger files contribute
// nothing rather than stall the spawn on a slow disk.
const listFileCap = 64 * 1024

// binIdentityFlags declares how a known bin takes the engagement face. Flag
// shapes verified against the pinned versions' --help (docs/bin-identity-flags.md).
type binIdentityFlags struct {
	uaArgs    func(ua string) []string // nil → the UA rides as a -H pair
	headerArg string
}

// binTable maps the known bins. Bins absent from this table (curl, bash,
// subfinder, sqlmap, …) pass through byte-identical.
var binTable = map[string]binIdentityFlags{
	"nuclei": {nil, "-H"},
	"httpx":  {nil, "-H"},
	"katana": {nil, "-H"},
	"ffuf":   {nil, "-H"},
	"dalfox": {func(ua string) []string { return []string{"--user-agent", ua} }, "-H"},
}

// ApplyBinIdentity rewrites argv so the bin carries the session face when the
// engagement owns the targets: identity env in, argv out. Every decision is
// conservative — unknown bin, empty env, no recognizable URL, any out-of-scope
// URL, or an explicit UA the caller already passed all yield a byte-identical argv.
func ApplyBinIdentity(uaEnv, originsEnv string, argv ...string) []string {
	if len(argv) == 0 || (uaEnv == "" && originsEnv == "") {
		return argv
	}
	flags, ok := binTable[filepath.Base(argv[0])]
	if !ok {
		return argv
	}
	allowed := make(map[string]bool)
	for _, o := range strings.Split(originsEnv, ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	if !gateOpen(argv, allowed) {
		return argv
	}
	if uaEnv == "" || scanExplicitUA(argv) {
		return argv
	}
	out := append([]string(nil), argv...)
	if flags.uaArgs != nil {
		out = append(out, flags.uaArgs(uaEnv)...)
	} else {
		out = append(out, flags.headerArg, "User-Agent: "+uaEnv)
	}
	return out
}

// gateOpen reports whether every URL the argv reveals (inline tokens plus a
// small readable -l list file) belongs to the allowlist. No URL at all, an
// unreadable/oversized file with nothing else, or any out-of-scope URL keeps
// the identity off — the atomicity principle of the lane, applied to argv where
// a mid-run shed is impossible.
func gateOpen(argv []string, allowed map[string]bool) bool {
	found := 0
	inScope := 0
	collect := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			return
		}
		key := config.AssessmentOriginKey(u)
		if key == "" {
			return
		}
		found++
		if allowed[key] {
			inScope++
		}
	}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if strings.Contains(tok, "://") {
			collect(tok)
			continue
		}
		if (tok == "-l" || tok == "--list") && i+1 < len(argv) {
			i++
			if data, err := os.ReadFile(argv[i]); err == nil && len(data) <= listFileCap {
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					collect(line)
				}
			}
		}
	}
	return found > 0 && found == inScope
}

// scanExplicitUA reports whether the caller already put a User-Agent on the
// command line: the explicit UA wins over the injected one.
func scanExplicitUA(argv []string) bool {
	isHeaderFlag := map[string]bool{"-H": true, "-header": true, "-headers": true, "--headers": true}
	isUAFlag := map[string]bool{"-ua": true, "--user-agent": true}
	for i := 0; i < len(argv); i++ {
		name, val, hasEq := strings.Cut(argv[i], "=")
		_, h := isHeaderFlag[name]
		_, u := isUAFlag[name]
		if !h && !u {
			continue
		}
		v := val
		if !hasEq && i+1 < len(argv) {
			v = argv[i+1]
			i++
		}
		if u {
			return true
		}
		hn, _, _ := strings.Cut(v, ":")
		if strings.EqualFold(strings.TrimSpace(hn), "User-Agent") {
			return true
		}
	}
	return false
}
