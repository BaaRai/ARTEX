// Package gitpolicy neutralizes git configuration that executes code.
// It edits the config file in one pass and does not invoke git.
package gitpolicy

import (
	"strconv"
	"strings"
)

// safeArgs are command-line overrides applied to every git invocation.
// Command-line config outranks the repository file, so a clone whose checkout
// runs inside the same process still does not honor a hostile value.
// core.hooksPath points at an empty directory created in the worker image.
var safeArgs = []string{
	"-c", "core.fsmonitor=",
	"-c", "core.sshCommand=",
	"-c", "core.askPass=",
	"-c", "core.hooksPath=/usr/local/share/artex-no-hooks",
	"-c", "credential.helper=",
	"-c", "diff.external=",
}

// SafeArgs drops a caller -c that would turn one of those keys back on, then
// inserts the overrides in front. Git applies the last -c, so leaving the
// caller's copy in place would undo the override.
func SafeArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" && i+1 < len(args):
			if hostileOverride(args[i+1]) {
				i++
				continue
			}
		case strings.HasPrefix(a, "-c") && len(a) > 2 && hostileOverride(a[2:]):
			continue
		}
		filtered = append(filtered, a)
	}
	out := make([]string, 0, len(filtered)+len(safeArgs))
	out = append(out, safeArgs...)
	return append(out, filtered...)
}

func hostileOverride(kv string) bool {
	key, _, _ := strings.Cut(kv, "=")
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "core.fsmonitor", "core.sshcommand", "core.askpass", "core.hookspath", "core.gitproxy",
		"credential.helper", "diff.external":
		return true
	}
	if strings.HasPrefix(key, "alias.") || strings.HasPrefix(key, "include.") || strings.HasPrefix(key, "includeif.") {
		return true
	}
	if strings.HasPrefix(key, "filter.") {
		base := key[strings.LastIndex(key, ".")+1:]
		return base == "smudge" || base == "clean" || base == "process"
	}
	return false
}

// Env is the override set for the worker container. hooksPath points at an
// empty directory on that image's read-only root. The runner host does not
// have that directory, so a local Bash uses EnvHost.
func Env() []string { return gitEnv(true) }

// EnvHost is Env without hooksPath. Pointing the host git at a directory that
// is not there would fail every checkout.
func EnvHost() []string { return gitEnv(false) }

func gitEnv(hooks bool) []string {
	pairs := [][2]string{
		{"core.fsmonitor", ""},
		{"core.sshCommand", ""},
		{"core.askPass", ""},
		{"credential.helper", ""},
		{"diff.external", ""},
	}
	if hooks {
		pairs = append(pairs, [2]string{"core.hooksPath", "/usr/local/share/artex-no-hooks"})
	}
	out := make([]string, 0, 1+2*len(pairs))
	out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(len(pairs)))
	for i, p := range pairs {
		n := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+n+"="+p[0], "GIT_CONFIG_VALUE_"+n+"="+p[1])
	}
	return out
}

// NeutralizeConfig returns a copy of a git config with code-executing keys
// removed. removed lists section.key for each dropped key. include and
// includeIf sections are dropped whole, because they pull the keys back in.
// alias.* is dropped whole. A continuation line of a dropped key is dropped
// with it. Every other line is kept.
func NeutralizeConfig(in string) (out string, removed []string) {
	var b strings.Builder
	b.Grow(len(in))
	section := ""
	dropCont := false
	for _, line := range strings.Split(in, "\n") {
		if name, ok := sectionHeader(line); ok {
			section = name
			dropCont = false
			b.WriteString(line)
			b.WriteByte('\n')
			continue
		}
		if dropCont && isContinuation(line) {
			dropCont = strings.HasSuffix(strings.TrimRight(line, "\r"), `\`)
			continue
		}
		dropCont = false
		key, ok := configKey(line)
		if ok && dropKey(section, key) {
			removed = append(removed, section+"."+strings.ToLower(key))
			dropCont = strings.HasSuffix(strings.TrimRight(line, "\r"), `\`)
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), removed
}

func sectionHeader(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if len(t) < 3 || t[0] != '[' || t[len(t)-1] != ']' {
		return "", false
	}
	body := strings.TrimSpace(t[1 : len(t)-1])
	name, _, _ := strings.Cut(body, " ")
	name = strings.Trim(name, `"`)
	if name == "" {
		return "", false
	}
	return strings.ToLower(name), true
}

func configKey(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' {
		return "", false
	}
	key, _, ok := strings.Cut(t, "=")
	if !ok {
		return "", false
	}
	key = strings.TrimSpace(key)
	if key == "" || strings.ContainsAny(key, "[]#;") {
		return "", false
	}
	return key, true
}

func isContinuation(line string) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

func dropKey(section, key string) bool {
	key = strings.ToLower(key)
	switch section {
	case "alias", "include", "includeif":
		return true
	case "core":
		switch key {
		case "fsmonitor", "sshcommand", "askpass", "hookspath", "gitproxy":
			return true
		}
	case "credential":
		return key == "helper"
	case "diff":
		return key == "external"
	case "filter":
		return key == "smudge" || key == "clean" || key == "process"
	default:
	}
	return false
}
