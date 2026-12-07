// Package gitpolicy neutralizes git configuration that executes code.
// It edits the config file in one pass and does not invoke git.
package gitpolicy

import (
	"errors"
	"strconv"
	"strings"
)

const (
	// NoHooksDir is an empty directory on the worker image. core.hooksPath is
	// forced there so a repository hook has nowhere to run. The directory is
	// not created on the panel host.
	NoHooksDir = "/usr/local/share/artex-no-hooks"
	// RealGit is a copy of the git dispatcher. The public git paths point at
	// artex-git, which execs this binary. A worker can still exec this path
	// directly: the wrapper and the dispatcher run as the same uid, so the
	// sandbox, not the file mode, is the boundary.
	RealGit = "/usr/local/libexec/git-real"
	// ExecPath is the directory of git's helpers. RealGit does not live there,
	// so the wrapper sets GIT_EXEC_PATH or those helpers are not found.
	ExecPath = "/usr/lib/git-core"
)

// ErrSymlink is returned when a .git entry, config file or hooks directory is a
// symlink. The caller must not run git: writing through the link, or letting
// git follow it, would operate on a path the repository named but does not own.
var ErrSymlink = errors.New("gitpolicy: refusing to follow a symlink")

// safeOverrides are appended after the caller's arguments. Git uses the last
// -c, so these have to come last. diff.external and core.sshCommand are not
// here: an empty value makes git try to spawn an empty program, which breaks
// git diff and ssh remotes. Those keys are deleted from the file and from
// caller -c instead.
func safeOverrides(hooks bool) [][2]string {
	pairs := [][2]string{
		{"core.fsmonitor", ""},
		{"core.askPass", ""},
		{"credential.helper", ""},
		{"protocol.ext.allow", ""},
	}
	if hooks {
		pairs = append(pairs, [2]string{"core.hooksPath", NoHooksDir})
	}
	return pairs
}

// SafeArgs drops a caller -c or --config-env that would turn a code-executing
// key back on, then appends the worker overrides. A later caller -c would
// otherwise win.
func SafeArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			filtered = append(filtered, args[i:]...)
			i = len(args)
		case a == "-c" && i+1 < len(args):
			if hostileOverride(args[i+1]) {
				i++
				continue
			}
		case strings.HasPrefix(a, "-c") && len(a) > 2 && hostileOverride(a[2:]):
			continue
		case a == "--config-env" && i+1 < len(args):
			if hostileOverride(args[i+1]) {
				i++
				continue
			}
		case strings.HasPrefix(a, "--config-env="):
			if hostileOverride(strings.TrimPrefix(a, "--config-env=")) {
				continue
			}
		}
		filtered = append(filtered, a)
	}
	overrides := safeOverrides(true)
	out := make([]string, 0, len(filtered)+2*len(overrides))
	out = append(out, filtered...)
	for _, p := range overrides {
		out = append(out, "-c", p[0]+"="+p[1])
	}
	return out
}

func hostileOverride(kv string) bool {
	key, _, _ := strings.Cut(kv, "=")
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "core.fsmonitor", "core.sshcommand", "core.askpass", "core.hookspath", "core.gitproxy",
		"core.pager", "core.editor",
		"credential.helper", "diff.external",
		"gpg.program", "sequence.editor", "interactive.difffilter",
		"protocol.ext.allow":
		return true
	}
	if strings.HasPrefix(key, "alias.") || strings.HasPrefix(key, "include.") || strings.HasPrefix(key, "includeif.") || strings.HasPrefix(key, "pager.") {
		return true
	}
	if strings.HasPrefix(key, "filter.") {
		base := key[strings.LastIndex(key, ".")+1:]
		return base == "smudge" || base == "clean" || base == "process"
	}
	if strings.HasPrefix(key, "diff.") {
		base := key[strings.LastIndex(key, ".")+1:]
		return base == "textconv" || base == "command" || base == "external"
	}
	if strings.HasPrefix(key, "merge.") {
		return strings.HasSuffix(key, ".driver")
	}
	if strings.HasPrefix(key, "mergetool.") || strings.HasPrefix(key, "difftool.") {
		return strings.HasSuffix(key, ".cmd")
	}
	return false
}

// Env is the override set for the worker container. hooksPath points at an
// empty directory on that image's read-only root. The runner host does not
// have that directory, so a local Bash uses EnvHost.
func Env() []string { return gitEnv(true) }

// EnvHost is Env without hooksPath. Pointing the host git at a directory that
// is not there would fail a checkout on the panel.
func EnvHost() []string { return gitEnv(false) }

func gitEnv(hooks bool) []string {
	pairs := safeOverrides(hooks)
	out := make([]string, 0, 1+2*len(pairs))
	out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(len(pairs)))
	for i, p := range pairs {
		n := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+n+"="+p[0], "GIT_CONFIG_VALUE_"+n+"="+p[1])
	}
	return out
}

// ScrubEnv drops environment entries that inject git config or replace the
// helper directory. GIT_DIR is kept: it selects the repository, and that
// repository is neutralized before git runs.
func ScrubEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || hostileGitEnv(k) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func hostileGitEnv(k string) bool {
	u := strings.ToUpper(k)
	switch u {
	case "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH":
		return true
	}
	return strings.HasPrefix(u, "GIT_CONFIG_KEY_") || strings.HasPrefix(u, "GIT_CONFIG_VALUE_")
}

// NeutralizeConfig returns a copy of a git config with code-executing keys
// removed. removed lists section.key, or section.subsection.key, for each
// dropped key. include, includeIf and alias sections are dropped whole,
// because they pull the keys back in. A key on the same line as its section
// header is removed with the header kept, unless the whole section goes.
// A continuation line of a dropped key is dropped with it.
func NeutralizeConfig(in string) (out string, removed []string) {
	var b strings.Builder
	b.Grow(len(in))
	section, subsection := "", ""
	dropSection := false
	dropCont := false
	lines := strings.Split(in, "\n")
	// Split keeps an empty final element when the file ends in a newline.
	// Drop it so a second pass does not grow a blank line.
	if len(lines) > 0 && lines[len(lines)-1] == "" && strings.HasSuffix(in, "\n") {
		lines = lines[:len(lines)-1]
	}
	for _, line := range lines {
		if header, rest, sec, sub, ok := parseSectionLine(line); ok {
			section, subsection = sec, sub
			dropCont = false
			dropSection = sec == "alias" || sec == "include" || sec == "includeif"
			if dropSection {
				if rest != "" {
					if key, _, kok := parseKey(rest); kok {
						removed = append(removed, qualified(sec, sub, key))
					}
				}
				continue
			}
			if rest != "" {
				if key, _, kok := parseKey(rest); kok && dropKey(sec, sub, key, valueOf(rest)) {
					removed = append(removed, qualified(sec, sub, key))
					b.WriteString(header)
					b.WriteByte('\n')
					continue
				}
			}
			b.WriteString(strings.TrimRight(line, "\r"))
			b.WriteByte('\n')
			continue
		}
		if dropSection {
			if key, _, kok := parseKey(strings.TrimRight(line, "\r")); kok {
				removed = append(removed, qualified(section, subsection, key))
			}
			continue
		}
		if dropCont && isContinuation(line) {
			dropCont = continued(line)
			continue
		}
		dropCont = false
		key, raw, ok := parseKey(strings.TrimRight(line, "\r"))
		if ok && dropKey(section, subsection, key, valueOf(raw)) {
			removed = append(removed, qualified(section, subsection, key))
			dropCont = continued(line)
			continue
		}
		b.WriteString(strings.TrimRight(line, "\r"))
		b.WriteByte('\n')
	}
	return b.String(), removed
}

func qualified(section, subsection, key string) string {
	key = strings.ToLower(key)
	if subsection == "" {
		return section + "." + key
	}
	return section + "." + subsection + "." + key
}

func valueOf(kv string) string {
	_, v, _ := strings.Cut(kv, "=")
	return strings.TrimSpace(v)
}

// parseSectionLine reports the header text, the same-line remainder, and the
// section and subsection names. A trailing comment is not a remainder.
func parseSectionLine(line string) (header, rest, section, subsection string, ok bool) {
	t := strings.TrimSpace(strings.TrimRight(line, "\r"))
	if len(t) < 3 || t[0] != '[' {
		return "", "", "", "", false
	}
	inQuote := false
	end := -1
	for i := 1; i < len(t); i++ {
		switch t[i] {
		case '"':
			inQuote = !inQuote
		case ']':
			if !inQuote {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return "", "", "", "", false
	}
	header = t[:end+1]
	body := strings.TrimSpace(t[1:end])
	rest = strings.TrimSpace(t[end+1:])
	if strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
		rest = ""
	}
	name, sub, hasSub := strings.Cut(body, " ")
	name = strings.ToLower(strings.Trim(strings.TrimSpace(name), `"`))
	if name == "" || strings.ContainsAny(name, "[]#;") {
		return "", "", "", "", false
	}
	if hasSub {
		sub = strings.TrimSpace(sub)
		if len(sub) >= 2 && sub[0] == '"' && sub[len(sub)-1] == '"' {
			sub = sub[1 : len(sub)-1]
		}
		subsection = strings.ToLower(sub)
	}
	return header, rest, name, subsection, true
}

func parseKey(line string) (key, raw string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' {
		return "", "", false
	}
	key, _, found := strings.Cut(t, "=")
	if !found {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	if key == "" || strings.ContainsAny(key, " \t[]#;") {
		return "", "", false
	}
	return key, t, true
}

func isContinuation(line string) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

func continued(line string) bool {
	return strings.HasSuffix(strings.TrimRight(line, " \t\r"), `\`)
}

func dropKey(section, subsection, key, value string) bool {
	key = strings.ToLower(key)
	switch section {
	case "alias", "include", "includeif":
		return true
	case "core":
		switch key {
		case "fsmonitor", "sshcommand", "askpass", "hookspath", "gitproxy", "pager", "editor":
			return true
		}
	case "credential":
		return key == "helper"
	case "diff":
		if subsection == "" {
			return key == "external"
		}
		return key == "textconv" || key == "command"
	case "filter":
		return key == "smudge" || key == "clean" || key == "process"
	case "pager":
		return true
	case "merge":
		return subsection != "" && key == "driver"
	case "mergetool", "difftool":
		return key == "cmd"
	case "gpg":
		return key == "program"
	case "sequence":
		return key == "editor"
	case "interactive":
		return key == "difffilter"
	case "protocol":
		return subsection == "ext" && key == "allow"
	case "remote":
		return key == "url" && strings.HasPrefix(strings.ToLower(unquote(value)), "ext::")
	default:
	}
	return false
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}
