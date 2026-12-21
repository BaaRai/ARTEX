package intercept

import (
	"strings"
)

// parallelValueOpts are GNU parallel's options that take a separate operand,
// so the word after them is not the command. Every other option is a flag.
var parallelValueOpts = map[string]bool{
	"-j": true, "--jobs": true, "-S": true, "--sshlogin": true, "--sshloginfile": true,
	"-a": true, "--arg-file": true, "--colsep": true, "-I": true, "--replace": true,
	"--results": true, "--joblog": true, "-L": true, "--load": true, "--delay": true,
	"--timeout": true, "-n": true, "--max-args": true, "--tmpdir": true, "--block": true,
	"-N": true, "--max-lines": true, "--halt": true, "--limit": true, "--memfree": true,
	"--nice": true, "--basefile": true, "--env": true, "--rpl": true,
}

// mutatingThroughExecWrapper reports whether the command that a find -exec or a
// GNU parallel invocation runs is a mutating HTTP call. Both keep their child as
// a separate argv, so the per-client method and body flags never saw it: the
// command was classified read-only and could run beside another intent's
// mutation of the same stateful host.
//
// The command is split into its simple-command segments and each segment is
// unwrapped the way the classifier unwraps sudo, env, timeout and the other
// command wrappers, so `sudo find … -exec curl -d …` is read as find. Only a
// segment whose own program is find or parallel is examined, and only the child
// command is tested, so a quoted pattern that merely mentions the wrapper, and a
// read-only child, both stay reads.
func mutatingThroughExecWrapper(cmd string) bool {
	for _, seg := range shellSegments(cmd) {
		words := wrapperWords(seg)
		if len(words) == 0 {
			continue
		}
		prog, rest := unwrapSimpleCommand(words)
		switch strings.ToLower(wrapperProgramBase(prog)) {
		case "find":
			if child := findExecChild(rest); child != nil && childMutatesHTTP(child) {
				return true
			}
		case "parallel":
			if child := parallelChild(rest); child != nil && childMutatesHTTP(child) {
				return true
			}
		}
	}
	return false
}

// wrapperWords reads a segment as literal words, the shape unwrapSimpleCommand
// and the child scanners take.
func wrapperWords(seg string) []callWord {
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return nil
	}
	words := make([]callWord, len(fields))
	for i, f := range fields {
		words[i] = callWord{Value: f, Literal: true}
	}
	return words
}

// findExecChild returns the words find runs: the arguments after its exec
// predicate, up to the ';' terminator (one command per file) or '+' (one command
// with every file appended). It returns nil when the segment has no such
// predicate.
func findExecChild(rest []callWord) []callWord {
	for i, w := range rest {
		if !w.Literal {
			continue
		}
		switch strings.ToLower(w.Value) {
		case "-exec", "-execdir", "-ok", "-okdir":
			out := make([]callWord, 0, len(rest)-i)
			for _, c := range rest[i+1:] {
				v := strings.TrimPrefix(c.Value, "\\")
				if v == ";" || v == "+" {
					break
				}
				out = append(out, c)
			}
			if len(out) == 0 {
				return nil
			}
			return out
		}
	}
	return nil
}

// parallelChild returns the words GNU parallel runs: its own options come first,
// and the inputs follow the ':::' separator.
func parallelChild(rest []callWord) []callWord {
	out := make([]callWord, 0, len(rest))
	skipValue := false
	for _, w := range rest {
		if w.Literal && w.Value == ":::" {
			break
		}
		if len(out) == 0 {
			if w.Literal && w.Value == "--" {
				// End of options: the next word is the command.
				skipValue = false
				continue
			}
			if w.Literal && strings.HasPrefix(w.Value, "-") {
				// Only the options that take a separate operand consume the
				// next word. -k/--keep-order and the other flags do not, so
				// `parallel -k curl -d …` keeps curl as the command.
				skipValue = !strings.Contains(w.Value, "=") && parallelValueOpts[w.Value]
				continue
			}
			if skipValue {
				skipValue = false
				continue
			}
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// childMutatesHTTP reports whether a wrapper's child command is a mutating HTTP
// request. Only a known HTTP client or script interpreter is interpreted, so
// `-exec echo curl -d …` stays a read: the words are arguments to echo, not a
// request.
func childMutatesHTTP(words []callWord) bool {
	prog, _ := unwrapSimpleCommand(words)
	p := strings.ToLower(wrapperProgramBase(prog))
	if isScriptInterpreter(p) {
		// An interpreter child is read like one on the direct path: only its
		// inline payload can issue a request, so the interpreter's own flags
		// (-d for debug, -u for unbuffered) are never read as curl's.
		for _, payload := range interpreterPayloads(words) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, 0) {
				return true
			}
		}
		return false
	}
	if isShellWrapper(p) || p == "sh" || p == "bash" || p == "dash" || p == "zsh" || p == "ksh" {
		// A shell child runs its -c payload: classify that, not the shell text.
		for _, payload := range interpreterPayloads(words) {
			if _, mut, _, ok := classifyShellCommand(payload, 1); ok && mut {
				return true
			}
			if textMatchesMutatingHTTP(payload) {
				return true
			}
		}
		return false
	}
	if !httpClientProgs[p] && p != "post" && p != "put" && p != "delete" {
		return false
	}
	text := make([]string, 0, len(words))
	for _, w := range words {
		text = append(text, w.Value)
	}
	child := strings.Join(text, " ")
	if _, mut, _, ok := classifyShellCommand(child, 1); ok {
		return mut
	}
	return textMatchesMutatingHTTP(child)
}

// interpreterPayloads returns the inline program text an interpreter child
// carries: everything after -c/-e/-r (attached or separate), the bundled
// spelling of the same flag (-lc, -ec, -ic for shells, -we and -pe for perl),
// and --eval / --eval=CODE. A child that runs a script file carries no inline
// text and yields nothing.
func interpreterPayloads(words []callWord) []string {
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !w.Literal {
			continue
		}
		v := w.Value
		switch {
		case v == "-c" || v == "-e" || v == "-r" || v == "--eval" || v == "-Command":
			return []string{joinPayloadWords(words, i)}
		case shortBundleCarriesPayload(v):
			// The bundle's last flag takes the program text: bash -lc 'cmd',
			// perl -we 'code'.
			return []string{joinPayloadWords(words, i)}
		case strings.HasPrefix(v, "--eval="):
			return []string{strings.TrimSpace(strings.TrimPrefix(v, "--eval=") + " " + joinPayloadWords(words, i))}
		case strings.HasPrefix(v, "-c") && len(v) > 2,
			strings.HasPrefix(v, "-e") && len(v) > 2,
			strings.HasPrefix(v, "-r") && len(v) > 2:
			return []string{strings.TrimSpace(v[2:] + " " + joinPayloadWords(words, i))}
		}
	}
	return nil
}

// joinPayloadWords joins the words after i, which is the program text of a
// payload flag when the shell handed it over as separate words.
func joinPayloadWords(words []callWord, i int) string {
	rest := make([]string, 0, len(words)-i-1)
	for _, r := range words[i+1:] {
		rest = append(rest, r.Value)
	}
	return strings.Join(rest, " ")
}

// shortBundleCarriesPayload reports whether a bundled short-option word ends in
// a flag that takes the program text (-lc, -ec, -ic, -we, -pe). Only a script
// interpreter or a shell reaches this, so no other program's bundle is read.
func shortBundleCarriesPayload(v string) bool {
	if !strings.HasPrefix(v, "-") || strings.HasPrefix(v, "--") || len(v) < 3 || strings.Contains(v, "=") {
		return false
	}
	last := v[len(v)-1]
	return last == 'c' || last == 'e'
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
// newline) that are outside quotes and not escaped, so a separator inside a
// quoted argument (a python -c payload, a grep pattern) does not split it.
func shellSegments(cmd string) []string {
	out := make([]string, 0, 4)
	start := 0
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '\\':
			i++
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
