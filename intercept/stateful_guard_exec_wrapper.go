package intercept

import (
	"regexp"
	"strings"
)

// findExecRe finds find's exec predicates. Their child command is a separate
// argv, not a shell payload, so the shell parser never descends into it.
var findExecRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-exec(?:dir)?|-ok(?:dir)?)\s`)

// findExecChildEnd is where a find -exec child ends: the ';' terminator
// (escaped or quoted) runs one command per file, '+' runs one command with
// every file appended.
var findExecChildEndRe = regexp.MustCompile(`(?:^|\s)\\?;|\s\+\s|$`)

// mutatingThroughExecWrapper reports whether the command that a find -exec or a
// GNU parallel invocation runs is a mutating HTTP call. Both keep their child as
// a separate argv, so the per-client method and body flags never saw it: the
// command was classified read-only and could run beside another intent's
// mutation of the same stateful host.
//
// The command is split into its simple-command segments first and only a
// segment whose own program is find or parallel is examined, so a quoted
// pattern that merely contains "parallel curl -d …" (a grep or sed argument)
// stays a read. Only the child segment is examined, so a read-only child stays a
// read. The scan is one level deep; a wrapper nested inside the child is left to
// the normal text rules, which still see the whole command.
func mutatingThroughExecWrapper(cmd string) bool {
	for _, seg := range shellSegments(cmd) {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		prog := strings.ToLower(wrapperProgramBase(fields[0]))
		switch prog {
		case "find":
			for _, loc := range findExecRe.FindAllStringIndex(seg, -1) {
				rest := seg[loc[1]:]
				end := len(rest)
				if m := findExecChildEndRe.FindStringIndex(rest); m != nil && m[0] > 0 {
					end = m[0]
				}
				if child := strings.TrimSpace(rest[:end]); child != "" && textMatchesMutatingHTTP(child) {
					return true
				}
			}
		case "parallel":
			// GNU parallel runs the words after its options as the command,
			// with the inputs following the ::: separator.
			rest := strings.TrimSpace(seg[len(fields[0]):])
			end := len(rest)
			if i := strings.Index(rest, ":::"); i >= 0 {
				end = i
			}
			if child := strings.TrimSpace(rest[:end]); child != "" && textMatchesMutatingHTTP(child) {
				return true
			}
		}
	}
	return false
}

// wrapperProgramBase is the program name of a command word: the last path
// element, so /usr/bin/find and ./find are read as find.
func wrapperProgramBase(word string) string {
	word = strings.Trim(word, `"'`)
	if i := strings.LastIndexByte(word, '/'); i >= 0 {
		word = word[i+1:]
	}
	return word
}

// shellSegments splits a command on its separators (';', '&&', '||', '|',
// newline). It does not model quoting: a separator inside a quoted argument
// splits too, which can only shorten a segment, and a segment that starts with a
// quoted word is not read as find or parallel anyway.
func shellSegments(cmd string) []string {
	out := make([]string, 0, 4)
	start := 0
	for i := 0; i < len(cmd); i++ {
		switch cmd[i] {
		case ';', '|', '\n':
			if seg := strings.TrimSpace(cmd[start:i]); seg != "" {
				out = append(out, seg)
			}
			start = i + 1
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				if seg := strings.TrimSpace(cmd[start:i]); seg != "" {
					out = append(out, seg)
				}
				i++
				start = i + 1
			}
		}
	}
	if seg := strings.TrimSpace(cmd[start:]); seg != "" {
		out = append(out, seg)
	}
	return out
}
