package agent

import (
	"path/filepath"
	"regexp"
	"strings"
)

// checkpointShellArg matches one shell argument, including compound arguments
// made of unquoted and complete single- or double-quoted segments. Quoted
// segments may contain spaces, so a password like admin:'two words' is
// consumed whole instead of leaving the tail behind.
const checkpointShellArg = `(?:"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|'[^']*'|\\[\s\S]|[^\s"'\\|;&<>])+`

var checkpointLabelLineRe = regexp.MustCompile(`(?i)^[ \t]*[*_#>` + "`" + `]*[a-z][a-z0-9 _-]{0,30}:(?:\s|$)`)

// splitCheckpointSegments keeps a labeled checkpoint line from pairing an
// unmatched quote in prose with a quote in a later command, while keeping
// continued command lines and multiline quoted command arguments together.
func splitCheckpointSegments(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	parts := make([]string, 0, len(lines))
	var cur strings.Builder
	var quote byte
	escaped, continuation, lineIsCommand := false, false, false
	for _, line := range lines {
		if line == "" {
			continue
		}
		if cur.Len() > 0 && !continuation && !(quote != 0 && lineIsCommand) && checkpointLabelLineRe.MatchString(line) {
			parts = append(parts, cur.String())
			cur.Reset()
			quote, escaped, lineIsCommand = 0, false, false
		}
		if !continuation && !(quote != 0 && lineIsCommand) {
			lineIsCommand = checkpointLineIsCommand(line)
		}
		cur.WriteString(line)
		body := strings.TrimSuffix(line, "\n")
		for i := 0; i < len(body); i++ {
			c := body[i]
			if escaped {
				escaped = false
				continue
			}
			if quote != 0 {
				if c == '\\' {
					escaped = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"', '\'':
				quote = c
			}
		}
		if escaped {
			escaped = false
			if lineIsCommand {
				continuation = true
				continue
			}
		}
		if quote != 0 && lineIsCommand {
			continuation = true
			continue
		}
		quote, escaped, continuation, lineIsCommand = 0, false, false, false
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func checkpointLineIsCommand(line string) bool {
	trimmed := strings.TrimSpace(line)
	if checkpointLabelLineRe.MatchString(line) {
		lower := strings.ToLower(strings.TrimLeft(trimmed, "*_#>` \t"))
		return strings.HasPrefix(lower, "command:")
	}
	for _, field := range strings.Fields(trimmed) {
		word := strings.Trim(field, "`*_>")
		if word == "" {
			continue
		}
		if strings.HasSuffix(word, ":") && !strings.Contains(word, "://") {
			return strings.EqualFold(word, "Command:")
		}
		if shellAssignment(word) {
			continue
		}
		return checkpointCommandName(word)
	}
	return false
}

var (
	checkpointSessionRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?session["']?\s*=\s*(?:` + checkpointShellArg + `)`)
	checkpointFlagRe    = regexp.MustCompile(`(?i)(^|\s)(?:(--cookie|--user|--auth|--password)(\s+|=)|(-b|-u|-a)(\s+|=)?)(` + checkpointShellArg + `)`)
)

// redactCheckpointText applies the debrief redaction to a budget checkpoint and
// also masks command-line credential options and session= assignments. The
// option handling is command-aware and checks the value shape so ordinary
// arguments such as "sort -u urls.txt" or "ls -a /work" stay intact.
func redactCheckpointText(s string) string {
	var out strings.Builder
	for _, part := range splitCheckpointSegments(s) {
		part = redactCheckpointCLIFlags(part)
		part = checkpointSessionRe.ReplaceAllString(part, "${1}[redacted]")
		out.WriteString(part)
	}
	return redactDebriefText(out.String())
}

func redactCheckpointCLIFlags(s string) string {
	matches := checkpointFlagRe.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if start < last {
			continue
		}
		var flag string
		var flagStart, flagEnd, sepStart, sepEnd, argStart, argEnd int
		if m[4] >= 0 { // long option: separator is mandatory
			flagStart, flagEnd = m[4], m[5]
			sepStart, sepEnd = m[6], m[7]
			argStart, argEnd = m[12], m[13]
		} else {
			flagStart, flagEnd = m[8], m[9]
			if m[10] >= 0 {
				sepStart, sepEnd = m[10], m[11]
			}
			argStart, argEnd = m[12], m[13]
		}
		flag = s[flagStart:flagEnd]
		arg := s[argStart:argEnd]
		b.WriteString(s[last:start])
		if checkpointFlagAllowed(s, start, flag, arg) {
			b.WriteString(s[m[2]:m[3]]) // leading whitespace
			b.WriteString(s[flagStart:flagEnd])
			if sepEnd > sepStart {
				b.WriteString(s[sepStart:sepEnd])
			}
			b.WriteString("[redacted]")
		} else {
			b.WriteString(s[start:end])
		}
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func checkpointFlagAllowed(s string, start int, flag, arg string) bool {
	cmd := checkpointCommandBefore(s, start)
	switch strings.ToLower(flag) {
	case "--password":
		return true
	case "-u", "--user", "-a", "--auth":
		if !strings.Contains(arg, ":") {
			return false
		}
		switch cmd {
		case "curl", "wget", "http", "https", "xh", "xhs":
			return true
		}
	case "-b", "--cookie":
		return cmd == "curl"
	}
	return false
}

// checkpointCommandBefore returns the basename of the command word governing
// the flag at pos, using shell quote-aware tokenization so quoted separators,
// escaped spaces and environment assignments do not hide the command.
func checkpointCommandBefore(s string, pos int) string {
	prefix := s[:pos]
	var words []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	commandSeen, lineIsProse := false, false
	noteWord := func(word string) {
		w := strings.Trim(word, "`")
		if w == "" {
			return
		}
		if strings.HasSuffix(w, ":") && !strings.Contains(w, "://") {
			if strings.EqualFold(w, "Command:") {
				commandSeen = true
				lineIsProse = false
			} else if !commandSeen {
				lineIsProse = true
			}
			return
		}
		if shellAssignment(w) || lineIsProse || commandSeen {
			return
		}
		if checkpointCommandName(w) {
			commandSeen = true
			return
		}
		lineIsProse = true
	}
	flush := func() {
		if cur.Len() > 0 {
			word := cur.String()
			words = append(words, word)
			noteWord(word)
			cur.Reset()
		}
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if c == '\n' {
			if escaped {
				// Backslash-newline is a shell line continuation, but only
				// inside a command, not at the end of progress prose. The
				// executable may still be buffered before its first space.
				escaped = false
				if !lineIsProse && (commandSeen || checkpointCommandName(cur.String())) {
					continue
				}
			}
			if (inSingle || inDouble) && commandSeen && !lineIsProse {
				// A newline inside a quoted argument of a command belongs to
				// the argument; keep the executable across the line break.
				cur.WriteByte(c)
				continue
			}
			// A newline separates checkpoint progress prose from the command
			// line; an unmatched quote in prose must not hide the next command.
			flush()
			words = nil
			inSingle, inDouble, escaped = false, false, false
			commandSeen, lineIsProse = false, false
			continue
		}
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ';', '|', '&':
			flush()
			words = nil
		case ' ', '\t', '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	for i := 0; i < len(words); i++ {
		word := strings.Trim(words[i], "`")
		if word == "" {
			continue
		}
		if strings.HasSuffix(word, ":") && !strings.Contains(word, "://") {
			continue // a checkpoint label such as Command:
		}
		if shellAssignment(word) {
			continue
		}
		base := filepath.Base(word)
		switch base {
		case "sudo":
			i = skipWrapperOptions(words, i+1, map[string]bool{"-u": true, "-g": true, "-p": true, "-C": true, "-D": true, "-h": true, "-r": true, "-t": true, "-T": true, "-U": true, "-G": true, "--user": true, "--group": true, "--prompt": true, "--close-from": true, "--chdir": true, "--host": true, "--role": true, "--type": true, "--command-timeout": true, "--other-user": true}) - 1
			continue
		case "env":
			i = skipWrapperOptions(words, i+1, map[string]bool{"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true, "--split-string": true}) - 1
			continue
		case "command":
			i = skipWrapperOptions(words, i+1, nil) - 1
			continue
		case "time":
			i = skipWrapperOptions(words, i+1, map[string]bool{"-f": true, "-o": true, "--format": true, "--output": true}) - 1
			continue
		case "nice":
			i = skipWrapperOptions(words, i+1, map[string]bool{"-n": true, "--adjustment": true}) - 1
			continue
		case "nohup":
			continue
		case "exec":
			i = skipWrapperOptions(words, i+1, map[string]bool{"-a": true, "--argv0": true}) - 1
			continue
		}
		return base
	}
	return ""
}

func checkpointCommandName(word string) bool {
	switch filepath.Base(strings.Trim(word, "`")) {
	case "curl", "wget", "http", "https", "xh", "xhs",
		"sudo", "env", "command", "time", "nice", "nohup", "exec":
		return true
	}
	return false
}

func skipWrapperOptions(words []string, start int, valueOpts map[string]bool) int {
	for i := start; i < len(words); {
		word := strings.Trim(words[i], "`")
		if word == "" {
			i++
			continue
		}
		if word == "--" {
			return i + 1
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			if strings.Contains(word, "=") || !valueOpts[word] {
				i++
				continue
			}
			i += 2
			continue
		}
		if shellAssignment(word) {
			i++
			continue
		}
		return i
	}
	return len(words)
}

func shellAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	for i, r := range word[:eq] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
