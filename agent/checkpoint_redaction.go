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
const checkpointShellArg = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\\.|[^\s"'\\])+`

var (
	checkpointSessionRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?session["']?\s*=\s*(?:` + checkpointShellArg + `)`)
	checkpointFlagRe    = regexp.MustCompile(`(?i)(^|\s)(?:(--cookie|--user|--auth|--password)(\s+|=)|(-b|-u|-a)(\s+|=)?)(` + checkpointShellArg + `)`)
)

// redactCheckpointText applies the debrief redaction to a budget checkpoint and
// also masks command-line credential options and session= assignments. The
// option handling is command-aware and checks the value shape so ordinary
// arguments such as "sort -u urls.txt" or "ls -a /work" stay intact.
func redactCheckpointText(s string) string {
	s = redactCheckpointCLIFlags(s)
	s = checkpointSessionRe.ReplaceAllString(s, "${1}[redacted]")
	return redactDebriefText(s)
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
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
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
		case ';', '|', '&', '\n':
			flush()
			words = nil
		case ' ', '\t', '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	for _, word := range words {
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
		case "sudo", "env", "command", "time", "nice", "nohup", "exec":
			continue
		}
		return base
	}
	return ""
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
