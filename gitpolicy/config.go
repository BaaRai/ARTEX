// Package gitpolicy neutralizes git configuration that executes code.
// It edits the config file in one pass and does not invoke git.
package gitpolicy

import "strings"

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

// SafeArgs inserts those overrides in front of the caller's git arguments.
func SafeArgs(args []string) []string {
	out := make([]string, 0, len(args)+len(safeArgs))
	out = append(out, safeArgs...)
	return append(out, args...)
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
