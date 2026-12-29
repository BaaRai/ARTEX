package gitpolicy

import "strings"

// commandIndex is the index of the first git subcommand in args, scanning only
// global options. `git commit -C <hash>` does not treat -C as a directory:
// that -C belongs to commit. `--` ends the global options.
func commandIndex(args []string) int {
	i := 0
	for i < len(args) {
		if args[i] == "--" {
			return i + 1
		}
		next, ok := skipGlobal(args, i)
		if !ok {
			return i
		}
		i = next
	}
	return len(args)
}

func skipGlobal(args []string, i int) (int, bool) {
	if i >= len(args) {
		return i, false
	}
	a := args[i]
	switch {
	case a == "-C" && i+1 < len(args):
		return i + 2, true
	case strings.HasPrefix(a, "-C") && len(a) > 2:
		return i + 1, true
	case a == "-c" && i+1 < len(args):
		return i + 2, true
	case strings.HasPrefix(a, "-c") && len(a) > 2:
		return i + 1, true
	case a == "--git-dir" && i+1 < len(args),
		a == "--work-tree" && i+1 < len(args),
		a == "--namespace" && i+1 < len(args),
		a == "--config-env" && i+1 < len(args),
		a == "--attr-source" && i+1 < len(args):
		return i + 2, true
	case strings.HasPrefix(a, "--git-dir="),
		strings.HasPrefix(a, "--work-tree="),
		strings.HasPrefix(a, "--namespace="),
		strings.HasPrefix(a, "--config-env="),
		strings.HasPrefix(a, "--attr-source="),
		strings.HasPrefix(a, "--exec-path="),
		strings.HasPrefix(a, "--list-cmds="):
		return i + 1, true
	case a == "--exec-path" && i+1 < len(args):
		return i + 2, true
	case a == "-h", a == "-p", a == "-P", a == "-v",
		a == "--help", a == "--version", a == "--paginate", a == "--no-pager",
		a == "--html-path", a == "--man-path", a == "--info-path",
		a == "--no-replace-objects", a == "--no-lazy-fetch", a == "--no-advice",
		a == "--bare", a == "--literal-pathspecs", a == "--glob-pathspecs",
		a == "--noglob-pathspecs", a == "--icase-pathspecs",
		a == "--no-optional-locks":
		return i + 1, true
	}
	return i, false
}

// SafeArgs drops a caller -c, --config-env or clone --config that would turn a
// code-executing key back on, then inserts the worker overrides immediately
// before the subcommand or a terminal global flag. Git accepts -c only before
// the terminal global flags. A helper
// invoked as git-upload-pack is rewritten by the wrapper into
// `git -c ... upload-pack` before this runs.
func SafeArgs(args []string) []string {
	cmdIdx := commandIndex(args)
	cmd := ""
	if cmdIdx < len(args) {
		cmd = args[cmdIdx]
	}
	filtered := make([]string, 0, len(args))
	for i := 0; i < cmdIdx; {
		next, ok := skipGlobal(args, i)
		if ok {
			if hostileGlobalConfig(args[i], args[i:next]) {
				i = next
				continue
			}
			filtered = append(filtered, args[i:next]...)
			i = next
			continue
		}
		filtered = append(filtered, args[i])
		i++
	}
	insert := len(filtered)
	if cmdIdx < len(args) {
		filtered = append(filtered, filterCloneArgs(cmd, args[cmdIdx:])...)
	}
	overrides := safeOverrides(NoHooksDir)
	if cmdIdx == len(args) {
		for i, arg := range filtered {
			if terminalGlobalFlag(arg) {
				insert = i
				break
			}
		}
	}
	out := make([]string, 0, len(filtered)+2*len(overrides))
	out = append(out, filtered[:insert]...)
	for _, p := range overrides {
		out = append(out, "-c", p[0]+"="+p[1])
	}
	out = append(out, filtered[insert:]...)
	return out
}

func terminalGlobalFlag(arg string) bool {
	switch arg {
	case "-h", "-v", "--help", "--version":
		return true
	default:
		return false
	}
}

func hostileGlobalConfig(arg string, span []string) bool {
	switch {
	case arg == "-c" && len(span) == 2:
		return hostileOverride(span[1])
	case strings.HasPrefix(arg, "-c") && len(arg) > 2:
		return hostileOverride(arg[2:])
	case arg == "--config-env" && len(span) == 2:
		return hostileOverride(span[1])
	case strings.HasPrefix(arg, "--config-env="):
		return hostileOverride(strings.TrimPrefix(arg, "--config-env="))
	default:
		return false
	}
}

func filterCloneArgs(command string, args []string) []string {
	if command != "clone" && command != "init" {
		return append([]string(nil), args...)
	}
	out := append([]string(nil), args[:1]...)
	for i := 1; i < len(args); {
		arg := args[i]
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "--") {
			name, value, hasValue := splitLongOption(arg)
			canonical, negated, known := resolveCloneLongOption(name)
			if known && canonical == "config" && !negated {
				key := value
				separate := false
				if !hasValue {
					if i+1 >= len(args) {
						out = append(out, arg)
						i++
						continue
					}
					key = args[i+1]
					separate = true
				}
				if hostileOverride(key) {
					i++
					if separate {
						i++
					}
					continue
				}
				out = append(out, arg)
				if separate {
					out = append(out, key)
					i += 2
				} else {
					i++
				}
				continue
			}
			out = append(out, arg)
			i++
			if known && !negated && cloneLongTakesValue(canonical) && !hasValue && i < len(args) {
				out = append(out, args[i])
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			kept, consumed, _ := filterShortCluster(arg, args, i)
			out = append(out, kept...)
			i += consumed
			continue
		}
		out = append(out, arg)
		i++
	}
	return out
}

func filterShortCluster(arg string, args []string, i int) (kept []string, consumed int, hostile bool) {
	cluster := arg[1:]
	consumed = 1
	keptChars := make([]rune, 0, len(cluster))
	for pos, r := range cluster {
		if r == 'c' {
			inline := cluster[pos+1:]
			key := inline
			separate := false
			if inline == "" {
				if i+1 >= len(args) {
					keptChars = append(keptChars, r)
					continue
				}
				key = args[i+1]
				separate = true
			}
			if hostileOverride(key) {
				hostile = true
				if separate {
					consumed++
				}
				break
			}
			if separate {
				consumed++
				kept = append(kept, arg, key)
			} else {
				kept = append(kept, arg)
			}
			return kept, consumed, false
		}
		keptChars = append(keptChars, r)
		if shortOptionTakesValue(r) {
			if pos+1 < len(cluster) || i+1 < len(args) {
				if pos+1 == len(cluster) {
					consumed++
					kept = append(kept, arg, args[i+1])
				} else {
					kept = append(kept, arg)
				}
				return kept, consumed, false
			}
			kept = append(kept, arg)
			return kept, consumed, false
		}
	}
	if !hostile {
		return append(kept, arg), consumed, false
	}
	if len(keptChars) > 0 {
		kept = append(kept, "-"+string(keptChars))
	}
	return kept, consumed, true
}

func shortOptionTakesValue(r rune) bool {
	switch r {
	case 'b', 'o', 'u', 'j':
		return true
	default:
		return false
	}
}

func splitLongOption(arg string) (name, value string, hasValue bool) {
	body := strings.TrimPrefix(arg, "--")
	if before, after, ok := strings.Cut(body, "="); ok {
		return before, after, true
	}
	return body, "", false
}

var cloneLongOptions = []string{
	"also-filter-submodules", "bare", "branch", "bundle-uri", "checkout",
	"config", "depth", "dissociate", "filter", "hardlinks", "jobs", "local",
	"mirror", "no-hardlinks", "origin", "progress", "quiet", "receive-pack",
	"recurse-submodules", "recursive", "reference", "reference-if-able",
	"remote-submodules", "reject-shallow", "revision", "separate-git-dir",
	"server-option", "shallow-exclude", "shallow-since", "shallow-submodules",
	"shared", "single-branch", "sparse", "tags", "template", "upload-pack",
	"verbose",
}

func resolveCloneLongOption(name string) (canonical string, negated, ok bool) {
	negated = strings.HasPrefix(name, "no-")
	if negated {
		name = strings.TrimPrefix(name, "no-")
	}
	match := ""
	for _, candidate := range cloneLongOptions {
		if name == candidate {
			return candidate, negated, true
		}
		if strings.HasPrefix(candidate, name) {
			if match != "" && match != candidate {
				return "", false, false
			}
			match = candidate
		}
	}
	if match == "" {
		return "", false, false
	}
	return match, negated, true
}

func cloneLongTakesValue(canonical string) bool {
	switch canonical {
	case "branch", "bundle-uri", "config", "depth", "filter", "jobs",
		"origin", "receive-pack", "recursive", "recurse-submodules",
		"reference", "reference-if-able", "revision", "separate-git-dir",
		"server-option", "shallow-exclude", "shallow-since", "template",
		"upload-pack":
		return true
	default:
		return false
	}
}

// HelperSubcommand maps a dashed git helper basename (git-upload-pack) to the
// subcommand the dispatcher accepts (upload-pack). Empty when argv0 is git.
func HelperSubcommand(argv0 string) string {
	base := argv0
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "", ".", "git", "artex-git", "git-real":
		return ""
	}
	if strings.HasPrefix(base, "git-") {
		return strings.TrimPrefix(base, "git-")
	}
	return ""
}
