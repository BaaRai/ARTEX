package gitpolicy

import (
	"fmt"
	"strings"
)

// keyMatch says how a hostileKeys row applies to a parsed git config entry.
type keyMatch int

const (
	matchSection  keyMatch = iota // every key in the section
	matchKey                      // this key, any subsection
	matchKeyNoSub                 // this key only with an empty subsection
	matchKeySub                   // this key only with a subsection
)

// hostileKey is one row of the hostile git config table. dropKey, SafeArgs,
// Env and the Helm admission list are derived from this slice. Order of rows
// with Force or ForceHooks set is the GIT_CONFIG_KEY_* sequence.
type hostileKey struct {
	Section     string
	Key         string // empty when Match is matchSection
	Match       keyMatch
	ValuePrefix string // if set, configValue(value) must have this prefix
	Force       string // dotted -c name; omitted for sshCommand/diff.external
	ForceValue  string // value written with Force; empty unless the key rejects ""
	ForceHooks  bool   // Force is core.hooksPath with the worker hooks directory
}

var hostileKeys = []hostileKey{
	// Worker -c / GIT_CONFIG_* (admission order).
	{Section: "core", Key: "fsmonitor", Match: matchKey, Force: "core.fsmonitor"},
	{Section: "core", Key: "askpass", Match: matchKey, Force: "core.askPass"},
	{Section: "credential", Key: "helper", Match: matchKey, Force: "credential.helper"},
	// An empty allow value is not legal. Git reports "unknown value" when a
	// command consults it, which is not the same as refusing the helper.
	{Section: "protocol", Key: "allow", Match: matchKey, Force: "protocol.ext.allow", ForceValue: "never"},
	{Section: "core", Key: "hookspath", Match: matchKey, ForceHooks: true},

	// Deleted from the file and from caller -c; not forced to an empty value.
	{Section: "alias", Match: matchSection},
	{Section: "include", Match: matchSection},
	{Section: "includeif", Match: matchSection},
	{Section: "pager", Match: matchSection},
	{Section: "gpg", Match: matchSection},
	{Section: "core", Key: "sshcommand", Match: matchKey},
	{Section: "core", Key: "gitproxy", Match: matchKey},
	{Section: "core", Key: "pager", Match: matchKey},
	{Section: "core", Key: "editor", Match: matchKey},
	{Section: "core", Key: "alternaterefscommand", Match: matchKey},
	{Section: "diff", Key: "external", Match: matchKey},
	{Section: "diff", Key: "textconv", Match: matchKeySub},
	{Section: "diff", Key: "command", Match: matchKeySub},
	{Section: "tar", Key: "command", Match: matchKeySub},
	{Section: "filter", Key: "smudge", Match: matchKey},
	{Section: "filter", Key: "clean", Match: matchKey},
	{Section: "filter", Key: "process", Match: matchKey},
	{Section: "merge", Key: "driver", Match: matchKeySub},
	{Section: "mergetool", Key: "cmd", Match: matchKey},
	{Section: "mergetool", Key: "path", Match: matchKey},
	{Section: "difftool", Key: "cmd", Match: matchKey},
	{Section: "difftool", Key: "path", Match: matchKey},
	{Section: "trailer", Key: "cmd", Match: matchKey},
	{Section: "trailer", Key: "command", Match: matchKey},
	{Section: "guitool", Key: "cmd", Match: matchKey},
	{Section: "hook", Key: "command", Match: matchKey},
	{Section: "gc", Key: "recentobjectshook", Match: matchKey},
	{Section: "imap", Key: "tunnel", Match: matchKey},
	{Section: "browser", Key: "cmd", Match: matchKey},
	{Section: "man", Key: "cmd", Match: matchKey},
	{Section: "sequence", Key: "editor", Match: matchKey},
	{Section: "interactive", Key: "difffilter", Match: matchKey},
	{Section: "uploadpack", Key: "packobjectshook", Match: matchKey},
	{Section: "sendemail", Key: "sendmailcmd", Match: matchKey},
	{Section: "sendemail", Key: "cccmd", Match: matchKey},
	{Section: "sendemail", Key: "headercmd", Match: matchKey},
	{Section: "sendemail", Key: "tocmd", Match: matchKey},
	// An absolute smtpServer is a command, not a host. Drop every value.
	{Section: "sendemail", Key: "smtpserver", Match: matchKey},
	{Section: "http", Key: "proxy", Match: matchKey},
	{Section: "http", Key: "cookiefile", Match: matchKey},
	{Section: "http", Key: "extraheader", Match: matchKey},
	{Section: "http", Key: "sslcainfo", Match: matchKey},
	{Section: "http", Key: "sslcapath", Match: matchKey},
	// false turns certificate checks off. true is the default, so dropping either is safe.
	{Section: "http", Key: "sslverify", Match: matchKey},
	{Section: "url", Key: "insteadof", Match: matchKey},
	{Section: "url", Key: "pushinsteadof", Match: matchKey},
	{Section: "submodule", Key: "update", Match: matchKey},
	{Section: "submodule", Key: "url", Match: matchKey, ValuePrefix: "ext::"},
	// Any value, including empty. An empty remote proxy turns the worker proxy off.
	{Section: "remote", Key: "proxy", Match: matchKey},
	{Section: "remote", Key: "uploadpack", Match: matchKey},
	{Section: "remote", Key: "receivepack", Match: matchKey},
	{Section: "remote", Key: "vcs", Match: matchKey},
	{Section: "remote", Key: "pushurl", Match: matchKey},
	{Section: "remote", Key: "url", Match: matchKey, ValuePrefix: "ext::"},
}

func safeOverrides(hooksPath string) [][2]string {
	var pairs [][2]string
	for _, r := range hostileKeys {
		switch {
		case r.ForceHooks:
			if hooksPath != "" {
				pairs = append(pairs, [2]string{"core.hooksPath", hooksPath})
			}
		case r.Force != "":
			pairs = append(pairs, [2]string{r.Force, r.ForceValue})
		}
	}
	return pairs
}

func hostileOverride(kv string) bool {
	key, val, _ := strings.Cut(kv, "=")
	return hostileDotted(strings.ToLower(strings.TrimSpace(key)), val)
}

func hostileDotted(key, value string) bool {
	if key == "" {
		return false
	}
	section, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	sub, last, hasSub := strings.Cut(rest, ".")
	if !hasSub {
		return dropKey(section, "", rest, value)
	}
	if dropKey(section, "", rest, value) {
		return true
	}
	if dropKey(section, sub, last, value) {
		return true
	}
	i := strings.LastIndex(rest, ".")
	if i > 0 && dropKey(section, rest[:i], rest[i+1:], value) {
		return true
	}
	return false
}

func dropKey(section, subsection, key, value string) bool {
	section = strings.ToLower(section)
	key = strings.ToLower(key)
	for _, r := range hostileKeys {
		if r.Section != section {
			continue
		}
		if r.Match == matchSection {
			return true
		}
		if r.Key != key {
			continue
		}
		switch r.Match {
		case matchKeyNoSub:
			if subsection != "" {
				continue
			}
		case matchKeySub:
			if subsection == "" {
				continue
			}
		}
		if r.ValuePrefix != "" {
			v := strings.ToLower(strings.TrimSpace(configValue(value)))
			if !strings.HasPrefix(v, r.ValuePrefix) {
				continue
			}
		}
		return true
	}
	return false
}

var hostileGitEnvNames = []string{
	"GIT_CONFIG_COUNT", gitConfigParametersEnv, "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
	"GIT_CONFIG", "GIT_CONFIG_NOSYSTEM",
	"GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH",
	"GIT_COMMON_DIR", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND",
	"GIT_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR",
	"GIT_TEMPLATE_DIR", "GIT_DIFF_OPTS",
	// GIT_SSL_NO_VERIFY overrides http.sslVerify. GIT_SSL_CAINFO is not here:
	// the worker points it at the task CA. GIT_SSL_CAPATH would add another CA dir.
	"GIT_SSL_NO_VERIFY", "GIT_SSL_CAPATH",
}

var hostileGitEnvPrefixes = []string{"GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"}

// ReservedGitEnv reports whether name is a git configuration or helper variable
// the worker sets or scrubs. sandbox.ValidateEnv uses this so the reserved
// names cannot drift from ScrubEnv.
func ReservedGitEnv(name string) bool {
	return hostileGitEnv(name)
}

func hostileGitEnv(k string) bool {
	u := strings.ToUpper(k)
	for _, n := range hostileGitEnvNames {
		if u == n {
			return true
		}
	}
	for _, p := range hostileGitEnvPrefixes {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}

// HelmGitConfigLists is the GIT_CONFIG_* fragment of the worker admission
// list, using the Linux worker paths. TestAdmissionYAMLMatchesTable checks
// deploy/helm/artex/templates/admission.yaml against this.
func HelmGitConfigLists() [][2]string {
	pairs := safeOverrides(NoHooksDir)
	out := [][2]string{
		{"GIT_CONFIG_NOSYSTEM", "^1$"},
		{"GIT_CONFIG_GLOBAL", celExact(NullConfig)},
		{"GIT_CONFIG_COUNT", fmt.Sprintf("^%d$", len(pairs))},
	}
	for i, p := range pairs {
		n := fmt.Sprintf("%d", i)
		out = append(out, [2]string{"GIT_CONFIG_KEY_" + n, celExact(p[0])}, [2]string{"GIT_CONFIG_VALUE_" + n, celExact(p[1])})
	}
	return out
}

func celExact(s string) string {
	var b strings.Builder
	b.WriteByte('^')
	for _, r := range s {
		if strings.ContainsRune(".+*?()[]{}|^$\\", r) {
			b.WriteByte('[')
			b.WriteRune(r)
			b.WriteByte(']')
		} else {
			b.WriteRune(r)
		}
	}
	b.WriteByte('$')
	return b.String()
}
