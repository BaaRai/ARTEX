package intercept

import "strings"

// launcherCommandReadings returns the command lines a tmux or bwrap
// invocation may run, in the shape unwrapWrapperWords steps through: bwrap
// runs the argv after its own options, and tmux runs the command text or
// argv its subcommands carry, read as the sh -c line tmux hands it to. The
// argv deny and ask rules already unwrap both (tmuxMatchesArgv and
// bwrapMatchesArgv, whose option tables this reuses); without the same step
// here a mutating request behind either was classified read-only, so it
// needed no baseline and took no mutation lease, and its completion could
// be recorded as the read-only baseline for the host. ok is false when the
// invocation runs no fixed command: tmux list-sessions, a bwrap with no
// trailing command, or a command built at run time.
func launcherCommandReadings(prog string, rest []callWord) (next [][]callWord, ok bool) {
	switch prog {
	case "bwrap":
		if cmd, found := bwrapCommandWords(rest); found {
			return [][]callWord{cmd}, true
		}
	case "tmux":
		next = tmuxCommandReadings(rest)
		return next, len(next) > 0
	}
	return nil, false
}

// bwrapCommandWords returns the argv bwrap runs: what follows its options,
// read with the same arity tables bwrapMatchesArgv uses, so an option value
// that looks like a command (a bind destination, a setenv value) is skipped
// with its option. An unknown option, --args, or a word built at run time
// in option position leaves the command unfixed.
func bwrapCommandWords(args []callWord) ([]callWord, bool) {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return nil, false
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if !strings.HasPrefix(tok, "--") {
			return nil, false
		}
		name := tok[2:]
		if name == "help" || name == "version" || name == "args" {
			return nil, false
		}
		switch {
		case bwrapOpt0[name]:
			i++
		case bwrapOpt1[name]:
			i += 2
		case bwrapOpt2[name]:
			i += 3
		case bwrapOpt3[name]:
			i += 4
		default:
			return nil, false
		}
		if i > len(args) {
			return nil, false
		}
	}
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

// tmuxCommandReadings returns one reading per command a tmux invocation
// runs: the global -c shell command, and each subcommand in a ";" chained
// sequence that carries a command. Subcommands that run no fixed command
// (list-sessions, a new-session with no command, a payload built at run
// time) contribute none.
func tmuxCommandReadings(args []callWord) [][]callWord {
	// Global options before the first subcommand, as in tmuxMatchesArgv:
	// no-arg: 2 8 C D l N u v V (-V prints the version and exits)
	// 1-arg: c (shell-command), f (config), L (socket name),
	// S (socket path), T (features). A config file is not read here, the
	// same way other opaque payloads stay read-only.
	var next [][]callWord
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return next
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch ch {
			case 'V':
				return nil
			case '2', '8', 'C', 'D', 'l', 'N', 'u', 'v':
				continue
			case 'c', 'f', 'L', 'S', 'T':
				var value callWord
				if j+1 < len(flags) {
					value = callWord{Value: flags[j+1:], Literal: true}
				} else if i+1 < len(args) {
					value = args[i+1]
					consumedNext = true
				} else {
					return next
				}
				if ch == 'c' && value.Literal {
					next = append(next, shellCommandWords(value.Value))
				}
				j = len(flags)
			default:
				return next
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	// tmux separates chained subcommands with a literal ";" argument.
	rest := args[i:]
	start := 0
	for idx := 0; idx <= len(rest); idx++ {
		if idx == len(rest) || (rest[idx].Literal && rest[idx].Value == ";") {
			if idx > start {
				next = append(next, tmuxSubcommandReadings(rest[start:idx])...)
			}
			start = idx + 1
		}
	}
	return next
}

// tmuxSubcommandReadings returns the readings for one tmux subcommand, the
// subcommands tmuxSubcmdMatchesArgv unwraps, with the same option tables so
// an option value that looks like a command (a session name, an environment
// assignment) is skipped with its option.
func tmuxSubcommandReadings(sub []callWord) [][]callWord {
	if len(sub) == 0 || !sub[0].Literal {
		return nil
	}
	name, rest := sub[0].Value, sub[1:]
	strip := func(shortNoArg, shortArg string) ([]callWord, map[byte]bool, bool) {
		return tmuxStripSubcmdOpts(&argvWalk{}, rest, shortNoArg, shortArg)
	}
	// shellOrExec is tmuxShellOrExecMatches as a reading: a single
	// positional argument runs through sh -c, several are execvp argv.
	shellOrExec := func(pos []callWord) [][]callWord {
		if payload, found := tmuxShellText(pos); found {
			return [][]callWord{shellCommandWords(payload)}
		}
		if len(pos) > 1 {
			return [][]callWord{pos}
		}
		return nil
	}
	switch name {
	case "new-session", "new":
		if pos, _, ok := strip("AdDEPX", "cefFnstxy"); ok {
			return shellOrExec(pos)
		}
	case "new-window", "neww":
		if pos, _, ok := strip("abdkPS", "ceFnt"); ok {
			return shellOrExec(pos)
		}
	case "split-window", "splitw":
		if pos, _, ok := strip("bdfhIPvZ", "ceFlpt"); ok {
			return shellOrExec(pos)
		}
	case "respawn-pane", "respawnp", "respawn-window", "respawnw":
		if pos, _, ok := strip("k", "cet"); ok {
			return shellOrExec(pos)
		}
	case "display-popup", "popup":
		if pos, _, ok := strip("BCE", "bcdehsStTwxy"); ok {
			return shellOrExec(pos)
		}
	case "run-shell", "run":
		pos, flags, ok := strip("bC", "cdt")
		if !ok || len(pos) == 0 {
			return nil
		}
		if flags['C'] {
			// -C executes a tmux command string, not shell text.
			if payload, found := tmuxShellText(pos); found {
				return tmuxCommandStringReadings(payload)
			}
			return nil
		}
		if payload, found := tmuxShellText(pos); found {
			return [][]callWord{shellCommandWords(payload)}
		}
	case "if-shell", "if":
		pos, flags, ok := strip("bF", "t")
		if !ok || len(pos) == 0 {
			return nil
		}
		var next [][]callWord
		branches := pos
		if !flags['F'] {
			// The condition is a shell command; the branches after it
			// are tmux command strings. With -F the condition is a
			// format and only the branches run commands.
			if pos[0].Literal {
				next = append(next, shellCommandWords(pos[0].Value))
			}
			branches = pos[1:]
		}
		for _, branch := range branches {
			if branch.Literal {
				next = append(next, tmuxCommandStringReadings(branch.Value)...)
			}
		}
		return next
	case "pipe-pane", "pipep":
		if pos, _, ok := strip("IOo", "t"); ok {
			if payload, found := tmuxShellText(pos); found {
				return [][]callWord{shellCommandWords(payload)}
			}
		}
	case "send-keys", "send":
		if pos, _, ok := strip("FHlMRX", "cNt"); ok {
			if payload, found := tmuxSendKeysText(pos); found {
				return [][]callWord{shellCommandWords(payload)}
			}
		}
	case "bind-key", "bind":
		pos, _, ok := strip("nr", "NTt")
		if !ok || len(pos) < 2 {
			return nil
		}
		// The words after the key are a tmux subcommand, possibly a
		// ";" chained sequence of them.
		var next [][]callWord
		rest := pos[1:]
		start := 0
		for idx := 0; idx <= len(rest); idx++ {
			if idx == len(rest) || (rest[idx].Literal && rest[idx].Value == ";") {
				if idx > start {
					next = append(next, tmuxSubcommandReadings(rest[start:idx])...)
				}
				start = idx + 1
			}
		}
		return next
	case "set-hook":
		if pos, _, ok := strip("agpRuw", "t"); ok && len(pos) >= 2 && pos[1].Literal {
			return tmuxCommandStringReadings(pos[1].Value)
		}
	case "set-option", "set":
		pos, _, ok := strip("agopquUwF", "t")
		if !ok || len(pos) < 2 || !pos[0].Literal {
			return nil
		}
		switch pos[0].Value {
		case "default-command", "default-shell", "lock-command":
			if pos[1].Literal {
				return [][]callWord{shellCommandWords(pos[1].Value)}
			}
		}
	}
	return nil
}

// tmuxShellText returns the shell command text a subcommand positional
// carries. On the parsed path it is one literal word. On the find and
// parallel child path the words come from splitting the rendered text, so
// a quoted payload is spread over several words with its quotes still on;
// joining them back until the quote closes recovers the one argument tmux
// receives. A payload built at run time is not fixed text.
func tmuxShellText(pos []callWord) (string, bool) {
	if len(pos) == 0 || !pos[0].Literal {
		return "", false
	}
	first := pos[0].Value
	if len(pos) == 1 {
		return first, true
	}
	if len(first) == 0 || (first[0] != '\'' && first[0] != '"') || openQuote(first) == 0 {
		return "", false
	}
	joined := first
	for _, w := range pos[1:] {
		if openQuote(joined) == 0 {
			break
		}
		joined += " " + w.Value
	}
	if openQuote(joined) != 0 {
		return "", false
	}
	inner, quoted := unquotedCommandText(joined)
	return inner, quoted
}

// tmuxSendKeysText returns the command line send-keys types into a pane,
// when an Enter key submits it. Keys typed without Enter run nothing yet,
// so they contribute no reading.
func tmuxSendKeysText(pos []callWord) (string, bool) {
	var sb strings.Builder
	entered := false
	for _, k := range pos {
		if !k.Literal {
			return "", false
		}
		switch k.Value {
		case "Enter", "C-m", "C-j", "KP+":
			sb.WriteByte('\n')
			entered = true
		case "Space":
			sb.WriteByte(' ')
		default:
			sb.WriteString(k.Value)
		}
	}
	if !entered {
		return "", false
	}
	return sb.String(), true
}

// tmuxCommandStringReadings returns the readings for a tmux command string:
// the run-shell -C payload, an if-shell branch, or a set-hook value. Each
// ";" separated segment is its own tmux subcommand, split the way
// tmuxCommandStringMatches splits it.
func tmuxCommandStringReadings(cmd string) [][]callWord {
	var next [][]callWord
	for _, segment := range splitTmuxCommandString(cmd) {
		segment = strings.TrimSpace(segment)
		if segment == "" || segment[0] == '-' {
			continue
		}
		next = append(next, tmuxSubcommandReadings(tmuxSegmentWords(segment))...)
	}
	return next
}

// tmuxSegmentWords splits one tmux command string segment into the words
// tmux receives, quotes and escapes removed.
func tmuxSegmentWords(segment string) []callWord {
	fields := wrapperWords(segment)
	var words []callWord
	for i := 0; i < len(fields); {
		text, _, next := shellWordAt(fields, i)
		words = append(words, callWord{Value: text, Literal: true, AssignLike: hasAssignPrefix(text)})
		i = next
	}
	return words
}
