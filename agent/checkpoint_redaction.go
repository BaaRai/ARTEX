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
const checkpointShellArg = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"'])+`

var (
	checkpointSessionRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?session["']?\s*=\s*(?:` + checkpointShellArg + `)`)
	checkpointFlagRe    = regexp.MustCompile(`(?i)(^|\s)(--cookie|--user|--auth|--password|-b|-u|-a)(\s+|=)?(` + checkpointShellArg + `)`)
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
		flag := s[m[4]:m[5]]
		arg := s[m[8]:m[9]]
		b.WriteString(s[last:start])
		if checkpointFlagAllowed(s, start, flag, arg) {
			b.WriteString(s[m[2]:m[5]]) // leading whitespace + option
			if m[6] >= 0 {
				b.WriteString(s[m[6]:m[7]]) // separator (whitespace or '=')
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
// the flag at pos: the current shell segment's first non-label, non-assignment
// token, skipping common wrappers.
func checkpointCommandBefore(s string, pos int) string {
	prefix := s[:pos]
	if cut := strings.LastIndexAny(prefix, "\n;|&"); cut >= 0 {
		prefix = prefix[cut+1:]
	}
	for _, field := range strings.Fields(prefix) {
		field = strings.Trim(field, `"'`+"`")
		if field == "" {
			continue
		}
		if strings.HasSuffix(field, ":") && !strings.Contains(field, "://") {
			continue // a checkpoint label such as Command:
		}
		if strings.Contains(field, "=") && !strings.HasPrefix(field, "-") && !strings.Contains(field, "/") {
			continue // VAR=value env assignment
		}
		base := filepath.Base(field)
		switch base {
		case "sudo", "env", "command", "time", "nice", "nohup", "exec":
			continue
		}
		return base
	}
	return ""
}
