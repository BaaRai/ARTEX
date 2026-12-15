// Package gitpolicy neutralizes git configuration that executes code.
// It edits the config file in one pass and does not invoke git.
package gitpolicy

import (
	"errors"
	"strings"
)

const (
	// NoHooksDir is an empty directory on the worker image. core.hooksPath is
	// forced there so a repository hook has nowhere to run.
	NoHooksDir = "/usr/local/share/artex-no-hooks"
	// RealGit is a copy of the git dispatcher. The public git paths point at
	// artex-git, which execs this binary. A worker can still exec this path
	// directly: the wrapper and the dispatcher run as the same uid, so the
	// sandbox, not the file mode, is the boundary.
	RealGit = "/usr/local/libexec/git-real"
	// ExecPath is the directory of git's helpers. RealGit does not live there,
	// so the wrapper sets GIT_EXEC_PATH or those helpers are not found.
	ExecPath = "/usr/lib/git-core"
	// NullConfig disables the user and system gitconfig when set as
	// GIT_CONFIG_GLOBAL. The worker image is Linux.
	NullConfig = "/dev/null"
)

// ErrSymlink is returned when a .git entry, config file or hooks directory is a
// symlink. The caller must not run git: writing through the link, or letting
// git follow it, would operate on a path the repository named but does not own.
var ErrSymlink = errors.New("gitpolicy: refusing to follow a symlink")

const utf8BOM = "\ufeff"

// NeutralizeConfig returns a copy of a git config with code-executing keys
// removed. removed lists section.key, or section.subsection.key, for each
// dropped key. include, includeIf and alias sections are dropped whole,
// because they pull the keys back in. A key on the same line as its section
// header is removed with the header kept, unless the whole section goes.
// A continuation line of a dropped key is dropped with it.
func NeutralizeConfig(in string) (out string, removed []string) {
	in = strings.TrimPrefix(in, utf8BOM)
	// Join a trailing backslash before deciding what is hostile. Git strips
	// that backslash and the newline, so `url = ex\` + `t::/bin/sh` is ext::.
	return neutralizeLines(configLines(in), len(in))
}

func neutralizeLines(lines []string, grow int) (out string, removed []string) {
	var b strings.Builder
	b.Grow(grow)
	section, subsection := "", ""
	dropSection := false
	dropCont := false
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if logical, span := logicalSpan(lines, i); span > 1 && !isSectionLine(logical) {
			key, raw, ok := parseKey(strings.TrimRight(logical, "\r"))
			if ok && (dropSection || dropKey(section, subsection, key, valueOf(raw))) {
				removed = append(removed, qualified(section, subsection, key))
				i += span - 1
				dropCont = false
				continue
			}
		}
		for _, piece := range splitSectionsOnLine(line) {
			if header, rest, sec, sub, ok := parseSectionLine(piece); ok {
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
				b.WriteString(strings.TrimRight(piece, "\r"))
				b.WriteByte('\n')
				continue
			}
			if dropSection {
				if key, _, kok := parseKey(strings.TrimRight(piece, "\r")); kok {
					removed = append(removed, qualified(section, subsection, key))
				}
				continue
			}
			if dropCont && isContinuation(piece) {
				dropCont = continued(piece)
				continue
			}
			dropCont = false
			key, raw, ok := parseKey(strings.TrimRight(piece, "\r"))
			if ok && dropKey(section, subsection, key, valueOf(raw)) {
				removed = append(removed, qualified(section, subsection, key))
				dropCont = continued(piece)
				continue
			}
			b.WriteString(strings.TrimRight(piece, "\r"))
			b.WriteByte('\n')
		}
	}
	return b.String(), removed
}

func isSectionLine(line string) bool {
	_, _, _, _, ok := parseSectionLine(strings.TrimSpace(line))
	return ok
}

func logicalSpan(lines []string, i int) (logical string, span int) {
	logical = strings.TrimRight(lines[i], "\r")
	span = 1
	for canContinue(logical) && i+span < len(lines) {
		trimmed := strings.TrimRight(logical, " \t")
		if !strings.HasSuffix(trimmed, `\`) {
			break
		}
		next := strings.TrimRight(lines[i+span], "\r")
		next = strings.TrimLeft(next, " \t")
		logical = trimmed[:len(trimmed)-1] + next
		span++
	}
	return logical, span
}

func canContinue(line string) bool {
	if !continued(line) {
		return false
	}
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' {
		return false
	}
	return true
}

func configLines(in string) []string {
	lines := strings.Split(in, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" && strings.HasSuffix(in, "\n") {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// splitSectionsOnLine splits consecutive headers on one line (`[core] [filter "x"]`).
// A `[` after a key=value is part of the value; git does not start a section there.
func splitSectionsOnLine(line string) []string {
	t := strings.TrimRight(line, "\r")
	var parts []string
	rest := t
	for rest != "" {
		header, after, _, _, ok := parseSectionLine(rest)
		if !ok {
			parts = append(parts, rest)
			break
		}
		after = strings.TrimSpace(after)
		if strings.HasPrefix(after, "[") {
			parts = append(parts, header)
			rest = after
			continue
		}
		parts = append(parts, rest)
		break
	}
	return parts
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
	return configValue(v)
}

// configValue unquotes git config values, concatenates adjacent quoted and
// unquoted spans, and drops a trailing comment. `"ext::"/bin/sh ; x` is
// `ext::/bin/sh`.
func configValue(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	i := 0
	for i < len(v) {
		c := v[i]
		if c == '"' {
			i++
			for i < len(v) {
				if v[i] == '\\' && i+1 < len(v) {
					b.WriteByte(v[i+1])
					i += 2
					continue
				}
				if v[i] == '"' {
					i++
					break
				}
				b.WriteByte(v[i])
				i++
			}
			continue
		}
		if c == '#' || c == ';' {
			break
		}
		b.WriteByte(c)
		i++
	}
	return strings.TrimSpace(b.String())
}

// parseSectionLine reports the header text, the same-line remainder, and the
// section and subsection names. A trailing comment is not a remainder.
// `[remote.origin]`, a tab before the quoted subsection, and `\"` inside the
// subsection are valid git.
func parseSectionLine(line string) (header, rest, section, subsection string, ok bool) {
	t := strings.TrimSpace(strings.TrimRight(line, "\r"))
	if strings.HasPrefix(t, utf8BOM) {
		t = strings.TrimPrefix(t, utf8BOM)
		t = strings.TrimSpace(t)
	}
	if len(t) < 3 || t[0] != '[' {
		return "", "", "", "", false
	}
	inQuote := false
	esc := false
	end := -1
	for i := 1; i < len(t); i++ {
		c := t[i]
		if inQuote {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if c == ']' {
			end = i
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
	section, subsection, ok = splitSectionBody(body)
	if !ok {
		return "", "", "", "", false
	}
	return header, rest, section, subsection, true
}

func splitSectionBody(body string) (section, subsection string, ok bool) {
	body = strings.TrimSpace(body)
	if body == "" {
		return "", "", false
	}
	i := strings.IndexAny(body, " \t")
	if i < 0 {
		section = strings.ToLower(strings.Trim(body, `"`))
		if j := strings.IndexByte(section, '.'); j > 0 {
			return section[:j], strings.ToLower(section[j+1:]), section[:j] != ""
		}
		if section == "" || strings.ContainsAny(section, "[]#;") {
			return "", "", false
		}
		return section, "", true
	}
	section = strings.ToLower(strings.TrimSpace(body[:i]))
	if section == "" || strings.ContainsAny(section, "[]#;") {
		return "", "", false
	}
	sub := unquoteSubsection(strings.TrimSpace(body[i+1:]))
	return section, strings.ToLower(sub), true
}

func unquoteSubsection(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' {
		return s
	}
	var b strings.Builder
	esc := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		if esc {
			b.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == '"' {
			return b.String()
		}
		b.WriteByte(c)
	}
	return b.String()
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
