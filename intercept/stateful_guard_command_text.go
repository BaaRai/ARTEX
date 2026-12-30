package intercept

import (
	"path"
	"strings"
)

// commandTextReadings converts a program that carries its command as text
// (ssh, gdb, make) into readings of the commands it runs, so the stateful
// guard classifies them like direct commands. The argv deny and ask rules
// already unwrap all three (sshMatchesArgv, gdbMatchesArgv, makeMatchesArgv,
// whose option tables are reused here), but the guard stepped past none of
// them: a POST behind an ssh remote command, a gdb shell escape or a make
// $(shell ...) classified read-only, needed no baseline, took no mutation
// lease, and its completion could be recorded as the read-only baseline for
// the host.
//
// Only explicit command text converts. An opaque payload stays a read, as
// elsewhere in the guard: an ssh config file, a gdb -x script, a make target
// whose recipes live in a makefile, and a gdb inferior named by a plain
// positional argument are not read. Each explicit command is one reading, so
// a read-only first command does not hide a mutating second one. Each reading
// carries its own command text, so classification and host collection judge
// that command, not the wrapper statement around it: a printed request in
// one reading is not charged to another, and the ssh destination is not a
// host the guard baselines. ok is false when the invocation carries no
// explicit command, and the program then classifies as itself, with no host
// of its own. truncated reports that extraction left command text unread, so
// the caller must assume a mutation even when no reading was produced.
func commandTextReadings(prog string, rest []callWord) (readings []queuedReading, truncated, ok bool) {
	var payloads []commandTextPayload
	var dir string
	var dirUnknown bool
	switch prog {
	case "ssh":
		payloads = sshCommandPayloads(rest)
	case "gdb":
		// GDB readings keep execution order: init-eval escapes,
		// then eval escapes, with the inferior at the run
		// command that starts it, so a shell escape that writes
		// a request file before run feeds the inferior and one
		// after run does not. The readings share one local
		// printed-file state in the caller, so file effects
		// propagate in that order.
		readings, dir, dirUnknown = gdbCommandReadings(rest)
	case "make", "gmake":
		var texts []string
		texts, truncated, dir, dirUnknown = makeCommandPayloads(rest)
		for _, text := range texts {
			payloads = append(payloads, commandTextPayload{text: text})
		}
	default:
		return nil, false, false
	}
	for _, payload := range payloads {
		if strings.TrimSpace(payload.text) != "" {
			readings = append(readings, queuedReading{
				words: shellTextReading(payload.text), text: payload.text,
				remote: payload.remote,
			})
		}
	}
	for i := range readings {
		readings[i].dir = dir
		readings[i].dirUnknown = dirUnknown
	}
	return readings, truncated, len(readings) > 0
}

// combineReadingDir folds one directory option value into the
// directory earlier options selected: a later relative directory is
// entered from the earlier one, an absolute one replaces it, and a
// value only known when the command runs, or one a symlink could
// redirect through a cancelled component, leaves the directory
// unknown so lookup falls back to the base name.
func combineReadingDir(dir string, dirUnknown bool, value string, literal bool) (string, bool) {
	if !literal || strings.ContainsAny(value, "$*?[") || strings.HasPrefix(value, "~") ||
		pathCancelsNamedComponent(value) {
		return "", true
	}
	if dirUnknown {
		if path.IsAbs(value) {
			return value, false
		}
		return "", true
	}
	if dir == "" || path.IsAbs(value) {
		return value, false
	}
	return path.Join(dir, value), false
}

// commandTextPayload is one explicit command text and whether it runs
// on a remote filesystem: an ssh remote command and RemoteCommand do,
// while a ProxyCommand, LocalCommand or KnownHostsCommand runs
// locally, as do gdb escapes, gdb inferiors and make bodies.
type commandTextPayload struct {
	text   string
	remote bool
}

// isCommandTextProg reports whether prog carries its command as text, so an
// invocation with no explicit command still has no host of its own.
func isCommandTextProg(prog string) bool {
	switch prog {
	case "ssh", "gdb", "make", "gmake":
		return true
	}
	return false
}

// shellTextReading is the sh -c reading of one command text. The text runs
// through a shell in every case converted here: the remote shell for ssh, a
// local shell for a gdb escape, a proxy or local command, a make $(shell ...)
// body and a make recipe.
func shellTextReading(payload string) []callWord {
	return []callWord{
		{Value: "sh", Literal: true},
		{Value: "-c", Literal: true},
		{Value: payload, Literal: true},
	}
}

// commandWordText is the text of one word: its literal value, or its shallow
// rendering when part of it is only known when it runs.
func commandWordText(w callWord) string {
	if w.Literal {
		return w.Value
	}
	if w.word != nil {
		return renderWordShallow(w.word)
	}
	return w.Value
}

// quotedWordText reads the value starting at rest[i] and returns its text and
// the index after it. On the direct path the value is one decoded argument,
// whose quote characters are literal text the program receives, so it is
// returned as it stands. In a find or parallel child the words arrive split
// on spaces with their quotes kept, so a quoted value spreads over several
// raw words: they are rejoined and the outer quotes removed, which is the
// text the program receives. Only raw words rejoin: an unmatched quote in a
// decoded argument must not consume the arguments after it.
func quotedWordText(rest []callWord, i int) (string, int) {
	text := commandWordText(rest[i])
	if !rest[i].raw || len(text) < 2 || (text[0] != '\'' && text[0] != '"') {
		return text, i + 1
	}
	joined, next := quotedJoinFrom(rest, i)
	if len(joined) >= 2 && joined[len(joined)-1] == joined[0] {
		return joined[1 : len(joined)-1], next
	}
	return text, i + 1
}

// quotedJoinFrom rejoins the raw words from rest[i] while a quote opened in
// them is still unclosed, returning the joined text and the index after it.
func quotedJoinFrom(rest []callWord, i int) (string, int) {
	joined := commandWordText(rest[i])
	for j := i; j+1 < len(rest); j++ {
		if !unclosedQuote(joined) {
			return joined, j + 1
		}
		joined += " " + commandWordText(rest[j+1])
	}
	return joined, len(rest)
}

// unclosedQuote reports whether s opens a quote it does not close, the shape
// a quoted value takes after the child word splitter. A quote inside the
// other kind is literal text, so "O'Brien.mk" is closed, and a backslash
// escapes the next character outside single quotes.
func unclosedQuote(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && quote != '\'':
			i++
		case quote != 0 && s[i] == quote:
			quote = 0
		case quote == 0 && (s[i] == '\'' || s[i] == '"'):
			quote = s[i]
		}
	}
	return quote != 0
}

// attachedOptionText returns the value of an option whose value is attached
// to the option word itself (--eval=..., -E...), rejoining a quoted value
// that the child word splitter spread over several raw words. A decoded
// argument keeps its exact value, quote characters included.
func attachedOptionText(rest []callWord, i, prefixLen int) (string, int) {
	if !rest[i].raw {
		return commandWordText(rest[i])[prefixLen:], i + 1
	}
	joined, next := quotedJoinFrom(rest, i)
	val := joined[prefixLen:]
	if len(val) >= 2 && (val[0] == '\'' || val[0] == '"') && val[len(val)-1] == val[0] {
		val = val[1 : len(val)-1]
	}
	return val, next
}

// sshCommandPayloads returns the command texts an ssh invocation runs: the
// remote command after the destination, which the remote shell parses, and
// the command options (ProxyCommand and KnownHostsCommand locally,
// LocalCommand locally after connecting, RemoteCommand on the remote host).
// OpenSSH keeps parsing options after the destination until the remote
// command begins, so an option value that looks like a command is skipped
// with its option. The mutation is keyed by the hosts the command names, as
// with adb shell: the destination itself is not a host the guard baselines,
// and a remote request to a named host mutates that host whoever sends it.
func sshCommandPayloads(rest []callWord) []commandTextPayload {
	var payloads []commandTextPayload
	seenDest := false
	endOpts := false
	for i := 0; i < len(rest); i++ {
		if !rest[i].Literal {
			if !seenDest {
				seenDest = true
				continue
			}
			return append(payloads, commandTextPayload{text: joinRemoteWords(rest[i:]), remote: true})
		}
		tok := rest[i].Value
		if rest[i].raw && strings.HasPrefix(tok, "-") && unclosedQuote(tok) {
			joined, next := quotedJoinFrom(rest, i)
			tok, i = joined, next-1
		}
		if tok == "--" && !endOpts {
			if seenDest {
				return append(payloads, commandTextPayload{text: joinRemoteWords(rest[i+1:]), remote: true})
			}
			endOpts = true
			continue
		}
		if endOpts || !strings.HasPrefix(tok, "-") || tok == "-" {
			if !seenDest {
				seenDest = true
				continue
			}
			return append(payloads, commandTextPayload{text: joinRemoteWords(rest[i:]), remote: true})
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			if ch == 'V' {
				// ssh -V prints the version and exits: no
				// command option or remote command runs.
				return nil
			}
			if ch == 'o' {
				var val string
				if j+1 < len(flags) {
					val = flags[j+1:]
				} else if i+1 < len(rest) {
					// A separate value the child splitter spread
					// over several raw words, such as
					// ProxyCommand='curl -X POST URL', rejoins
					// the way the attached form does. A decoded
					// value is the one argument ssh receives,
					// quote characters included.
					if rest[i+1].raw {
						joined, next := quotedJoinFrom(rest, i+1)
						val = joined
						if len(val) >= 2 && (val[0] == '\'' || val[0] == '"') && val[len(val)-1] == val[0] {
							val = val[1 : len(val)-1]
						}
						i = next - 2
					} else {
						val = commandWordText(rest[i+1])
					}
					consumedNext = true
				}
				if payload, ok := sshOptionCommandPayload(val); ok {
					payloads = append(payloads, payload)
				}
				break
			}
			switch {
			case strings.IndexByte(sshShortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(sshShortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else if i+1 < len(rest) {
					consumedNext = true
				}
			default:
				j = len(flags)
			}
		}
		if consumedNext {
			i++
		}
	}
	return payloads
}

// sshOptionCommandPayload returns the command text of one ssh -o option, for
// the options that run a command. It mirrors sshOptionMatches. Only
// RemoteCommand runs on the remote filesystem.
func sshOptionCommandPayload(opt string) (commandTextPayload, bool) {
	opt = strings.TrimSpace(opt)
	sep := strings.IndexAny(opt, "= \t")
	if sep <= 0 {
		return commandTextPayload{}, false
	}
	key := strings.TrimSpace(opt[:sep])
	val := strings.TrimLeft(strings.TrimSpace(opt[sep+1:]), "= \t")
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	switch strings.ToLower(key) {
	case "proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		if val == "" || strings.EqualFold(val, "none") {
			return commandTextPayload{}, false
		}
		return commandTextPayload{
			text:   val,
			remote: strings.EqualFold(key, "remotecommand"),
		}, true
	}
	return commandTextPayload{}, false
}

// gdbCommandReadings returns the shell escapes in gdb -ex and -iex
// commands and, for --args, the inferior argv as a reading of its
// own, in execution order: init-eval commands run before eval
// commands, and the inferior runs where a run or start command
// starts it, so a shell escape before that command can write the
// request file the inferior reads and one after it cannot. With no
// run command the inferior reading goes last, as before. The --cd
// directory the escapes and inferior run in is returned with them.
// Option parsing mirrors gdbMatchesArgv (getopt_long_only, so single-
// and double-dash long options both apply). A -x script file and
// python or source directives are opaque and stay reads.
type gdbEvent struct {
	payload string
	run     bool
}

func gdbCommandReadings(rest []callWord) (readings []queuedReading, dir string, dirUnknown bool) {
	var initEvents, evalEvents []gdbEvent
	var inferior []callWord
	finish := func() ([]queuedReading, string, bool) {
		events := append(initEvents, evalEvents...)
		inserted := false
		for _, ev := range events {
			if ev.run && inferior != nil && !inserted {
				readings = append(readings, queuedReading{
					words: inferior, text: joinRemoteWords(inferior),
				})
				inserted = true
			}
			if strings.TrimSpace(ev.payload) != "" {
				readings = append(readings, queuedReading{
					words: shellTextReading(ev.payload), text: ev.payload,
				})
			}
		}
		if inferior != nil && !inserted {
			readings = append(readings, queuedReading{
				words: inferior, text: joinRemoteWords(inferior),
			})
		}
		return readings, dir, dirUnknown
	}
	addCommand := func(init bool, expr string) {
		events := gdbCommandEvents(expr)
		if init {
			initEvents = append(initEvents, events...)
		} else {
			evalEvents = append(evalEvents, events...)
		}
	}
	seenPositional := false
	i := 0
	for i < len(rest) {
		tok := rest[i].Value
		if !rest[i].Literal {
			// An option word carrying an expansion
			// (--cd=$DIR) is still that option, with a
			// value only known when the command runs; it
			// does not make a later --args the positional
			// program's arguments.
			tok = commandWordText(rest[i])
			if !strings.HasPrefix(tok, "-") {
				seenPositional = true
				i++
				continue
			}
		}
		if rest[i].raw && unclosedQuote(tok) {
			joined, next := quotedJoinFrom(rest, i)
			tok, i = joined, next-1
		}
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			// GDB keeps parsing options after the positional
			// program, so a later -ex still runs. The program
			// itself stays opaque.
			seenPositional = true
			i++
			continue
		}
		opt := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
		name, eqVal, hasEq := strings.Cut(opt, "=")
		switch name {
		case "v", "version", "h", "help", "configuration":
			return nil, "", false
		case "args":
			// After a positional program, --args names that
			// program's arguments, not a command of its own.
			if !seenPositional && i+1 < len(rest) {
				inferior = rest[i+1:]
			}
			return finish()
		case "cd":
			if hasEq {
				if rest[i].raw && len(eqVal) >= 2 && (eqVal[0] == '\'' || eqVal[0] == '"') && eqVal[len(eqVal)-1] == eqVal[0] {
					eqVal = eqVal[1 : len(eqVal)-1]
				}
				dir, dirUnknown = combineReadingDir(dir, dirUnknown, eqVal, rest[i].Literal)
				i++
				continue
			}
			if i+1 >= len(rest) {
				return finish()
			}
			val, next := quotedWordText(rest, i+1)
			dir, dirUnknown = combineReadingDir(dir, dirUnknown, val, rest[i+1].Literal)
			i = next
			continue
		case "ex", "iex", "eval-command", "init-eval-command":
			init := name == "iex" || name == "init-eval-command"
			if hasEq {
				if rest[i].raw && len(eqVal) >= 2 && (eqVal[0] == '\'' || eqVal[0] == '"') && eqVal[len(eqVal)-1] == eqVal[0] {
					eqVal = eqVal[1 : len(eqVal)-1]
				}
				addCommand(init, eqVal)
				i++
				continue
			}
			if i+1 >= len(rest) {
				return finish()
			}
			val, next := quotedWordText(rest, i+1)
			addCommand(init, val)
			i = next
			continue
		case "x", "ix", "command", "init-command":
			if hasEq {
				i++
			} else {
				i += 2
			}
			continue
		}
		if hasEq || gdbLongNoArg[name] {
			i++
			continue
		}
		if gdbLongArg[name] {
			i += 2
			continue
		}
		i++
	}
	return finish()
}

// gdbCommandEvents returns the shell payloads and inferior starts in
// one gdb command string, in line order.
func gdbCommandEvents(expr string) []gdbEvent {
	var events []gdbEvent
	for line := range strings.SplitSeq(expr, "\n") {
		trimmed := strings.TrimSpace(line)
		if fields := strings.Fields(trimmed); len(fields) > 0 {
			switch strings.ToLower(fields[0]) {
			case "run", "r", "start", "starti":
				events = append(events, gdbEvent{run: true})
				continue
			}
		}
		for _, payload := range gdbShellPayloads(line) {
			events = append(events, gdbEvent{payload: payload})
		}
	}
	return events
}

// gdbShellPayloads returns the shell command texts in one gdb command
// string: a ! escape, a shell command, and the command after the pipe of a
// pipe command. It mirrors gdbEvalMatches, without its fail-closed cases.
func gdbShellPayloads(expr string) []string {
	var payloads []string
	for line := range strings.SplitSeq(expr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			payloads = append(payloads, strings.TrimSpace(line[1:]))
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "shell", "sh":
			payloads = append(payloads, strings.TrimSpace(line[len(fields[0]):]))
		case "pipe":
			if idx := strings.IndexByte(line, '|'); idx >= 0 {
				payloads = append(payloads, strings.TrimSpace(line[idx+1:]))
			}
		}
	}
	return payloads
}

// makeCommandPayloads returns the command texts a make invocation runs from
// its own arguments: $(shell ...) bodies in --eval fragments and in
// command-line variable assignments, which make expands while reading the
// makefile, the shell text of a != assignment, and the recipes an --eval
// fragment defines. A target name or an option operand carrying $(shell ...)
// is literal text to make and does not run, so only those shapes are read,
// and option operands are consumed before assignment syntax is checked.
// Recipes from a makefile stay opaque, as does a plain target. truncated
// reports that the $(shell ...) extraction budget ran out, so a body make
// runs was left unread. The -C directory the bodies and recipes run in is
// returned with them, folded in option order.
func makeCommandPayloads(rest []callWord) (payloads []string, truncated bool, dir string, dirUnknown bool) {
	remExprs := maxMakeShellExprs
	remBytes := maxMakeShellBytes
	addShellBodies := func(text string) {
		exprs, cut := extractMakeShellExprs(text, remExprs, remBytes)
		truncated = truncated || cut
		for _, body := range exprs {
			remExprs--
			remBytes -= len(body)
			payloads = append(payloads, body)
		}
	}
	addAssignment := func(text string) {
		if name, value, shell, ok := makeAssignment(text); ok {
			// A computed name expands while make reads the
			// assignment, so a $(shell ...) in the name runs
			// whatever the operator does with the value.
			addShellBodies(name)
			if shell {
				// Expansion runs before the value executes
				// as shell text, so a $(shell ...) inside
				// a != value is read first. The trailing
				// space stands for the whitespace after
				// the trimmed value, so a value ending
				// in an unclosed $(shell opener still
				// counts against the extraction budget.
				addShellBodies(value + " ")
				payloads = append(payloads, value)
			} else {
				addShellBodies(value + " ")
			}
		}
	}
	// Recipes run only after make has read every --eval fragment
	// and command-line assignment, so they are collected here and
	// queued after the argument loop: a recipe in an earlier
	// fragment reading a file a later fragment's != assignment
	// writes still charges that file's destination.
	var deferredRecipes []string
	addEval := func(fragment string) {
		// A comment runs nothing: strip it before looking for
		// $(shell ...) bodies, != assignments or recipes, so
		// comment text cannot classify as a command.
		//
		// Assignments are read in source order, as make
		// executes them while reading the fragment: a !=
		// producer on an earlier line feeds a $(shell ...)
		// consumer in a later assignment, and the reverse
		// order does not. Within one assignment, expansion
		// of the name and value runs before a != value
		// executes. Recipes run after every fragment is
		// read, so they are deferred, each preceded by the
		// $(shell ...) expansion of its own text.
		clean := stripMakeComments(fragment)
		for _, chunk := range makeEvalChunks(clean) {
			if strings.HasPrefix(chunk, "\t") {
				continue
			}
			name, value, shell, ok := makeEvalAssignment(chunk)
			if !ok {
				// A rule head expands while make reads
				// it; its recipe after the semicolon
				// does not, so only the head is read
				// here.
				head := chunk
				if semi := strings.IndexByte(chunk, ';'); semi >= 0 &&
					strings.Contains(chunk[:semi], ":") {
					head = chunk[:semi]
				}
				addShellBodies(head + " ")
				continue
			}
			addShellBodies(name)
			// The trailing space stands for the whitespace
			// after the trimmed value, as in addAssignment.
			addShellBodies(value + " ")
			if shell {
				payloads = append(payloads, value)
			}
		}
		deferredRecipes = append(deferredRecipes, makeEvalRecipes(clean)...)
	}
	endOpts := false
	pendingOperand := false
	pendingDir := false
	for i := 0; i < len(rest); i++ {
		if pendingOperand {
			// The operand of -f, -C and their kin is a file or
			// directory name, even when it spells an assignment.
			pendingOperand = false
			if pendingDir {
				pendingDir = false
				val, next := quotedWordText(rest, i)
				dir, dirUnknown = combineReadingDir(dir, dirUnknown, val, rest[i].Literal)
				i = next - 1
				continue
			}
			if rest[i].raw && rest[i].Literal && unclosedQuote(rest[i].Value) {
				_, next := quotedJoinFrom(rest, i)
				i = next - 1
			}
			continue
		}
		if !rest[i].Literal {
			// A directory option carrying an expansion
			// (--directory=$DIR) still moves the readings,
			// to a directory only known when make runs.
			text := commandWordText(rest[i])
			if !endOpts && makeDirectoryOperand(text) != "" {
				dir, dirUnknown = combineReadingDir(dir, dirUnknown,
					makeDirectoryOperand(text), false)
			}
			continue
		}
		tok := rest[i].Value
		if rest[i].raw && len(tok) > 0 && (tok[0] == '\'' || tok[0] == '"') {
			// A quoted assignment in a child: rejoin it and read
			// the assignment make receives. A decoded argument
			// that starts with a quote carries that quote to
			// make, so it is not an assignment.
			val, next := quotedWordText(rest, i)
			addAssignment(val)
			i = next - 1
			continue
		}
		if endOpts {
			addAssignment(tok)
			continue
		}
		switch {
		case tok == "--":
			endOpts = true
		case tok == "--eval" || tok == "-E":
			if i+1 < len(rest) {
				val, next := quotedWordText(rest, i+1)
				addEval(val)
				i = next - 1
			}
		case strings.HasPrefix(tok, "--eval="):
			val, next := attachedOptionText(rest, i, len("--eval="))
			addEval(val)
			i = next - 1
		case strings.HasPrefix(tok, "-E") && len(tok) > 2:
			val, next := attachedOptionText(rest, i, len("-E"))
			addEval(val)
			i = next - 1
		case makeBundledEval(tok) != "":
			// A bundle such as -kE...: the eval text is what
			// follows the E, rejoined when the child splitter
			// spread a quoted value over several words.
			prefix := len(tok) - len(makeBundledEval(tok))
			val, next := attachedOptionText(rest, i, prefix)
			addEval(val)
			i = next - 1
		case makeBundledEvalSeparate(tok):
			if i+1 < len(rest) {
				val, next := quotedWordText(rest, i+1)
				addEval(val)
				i = next - 1
			}
		case makeDirectoryOperand(tok) != "":
			// An attached directory operand: --directory=DIR,
			// -CDIR, or a bundle such as -kCDIR.
			prefix := len(tok) - len(makeDirectoryOperand(tok))
			val, next := attachedOptionText(rest, i, prefix)
			dir, dirUnknown = combineReadingDir(dir, dirUnknown, val, true)
			i = next - 1
		case makeDirectorySeparate(tok):
			pendingOperand = true
			pendingDir = true
		case makeOptionConsumesNext(tok):
			pendingOperand = true
		default:
			addAssignment(tok)
		}
	}
	for _, recipe := range deferredRecipes {
		addShellBodies(recipe + " ")
		payloads = append(payloads, recipe)
	}
	return payloads, truncated, dir, dirUnknown
}

// makeDirectoryOperand returns the directory attached to a -C or
// --directory option word, or "" when tok carries none. An operand
// letter before the C takes the rest of the word as its own operand,
// so -fC... is a makefile name, not a directory.
func makeDirectoryOperand(tok string) string {
	if val, ok := strings.CutPrefix(tok, "--directory="); ok {
		return val
	}
	if len(tok) < 3 || tok[0] != '-' || tok[1] == '-' {
		return ""
	}
	for j := 1; j < len(tok); j++ {
		if tok[j] == 'C' {
			return tok[j+1:]
		}
		if strings.IndexByte("fIoWE", tok[j]) >= 0 {
			return ""
		}
	}
	return ""
}

// makeDirectorySeparate reports whether tok is a -C or --directory
// option whose directory is the next word, including a bundle ending
// in C such as -kC.
func makeDirectorySeparate(tok string) bool {
	if tok == "--directory" {
		return true
	}
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' || tok[len(tok)-1] != 'C' {
		return false
	}
	return strings.IndexAny(tok[1:len(tok)-1], "fIoWE") < 0
}

// makeOptionConsumesNext reports whether tok is a make option whose operand
// is the next word: -f/--file/--makefile, -C/--directory,
// -I/--include-dir, -o/--old-file/--assume-old and
// -W/--what-if/--new-file/--assume-new. An attached operand (-fFILE,
// --file=FILE) and the optional operands of -j, -l and -O consume nothing.
// A bundled short option consumes the next word only when the operand
// letter is last, as in -kf FILE.
func makeOptionConsumesNext(tok string) bool {
	if name, ok := strings.CutPrefix(tok, "--"); ok {
		if strings.Contains(name, "=") {
			return false
		}
		switch name {
		case "file", "makefile", "directory", "include-dir",
			"old-file", "assume-old", "what-if", "new-file", "assume-new":
			return true
		}
		return false
	}
	if len(tok) < 2 || tok[0] != '-' {
		return false
	}
	for j := 1; j < len(tok); j++ {
		if strings.IndexByte("CfIoW", tok[j]) >= 0 {
			return j == len(tok)-1
		}
		if tok[j] == 'E' {
			return false
		}
	}
	return false
}

// makeBundledEval returns the eval text attached after the E of a bundled
// short option such as -kE..., or "" when tok carries none. An operand
// letter before the E takes the rest of the word as its own operand, so
// -fE... is a makefile name, not eval text.
func makeBundledEval(tok string) string {
	if len(tok) < 3 || tok[0] != '-' || tok[1] == '-' {
		return ""
	}
	for j := 1; j < len(tok); j++ {
		if strings.IndexByte("CfIoW", tok[j]) >= 0 {
			return ""
		}
		if tok[j] == 'E' {
			return tok[j+1:]
		}
	}
	return ""
}

// makeBundledEvalSeparate reports whether tok is a bundle ending in E, such
// as -kE, whose eval text is the next word.
func makeBundledEvalSeparate(tok string) bool {
	if len(tok) < 3 || tok[0] != '-' || tok[1] == '-' || tok[len(tok)-1] != 'E' {
		return false
	}
	return strings.IndexAny(tok[1:len(tok)-1], "CfIoW") < 0
}

// makeAssignment parses a make variable assignment, returning its name,
// its value and whether make runs that value as shell text directly (the
// != operator). The other operators, :=, ::=, :::=, ?=, += and =, expand
// $(shell ...) bodies in the value, immediately for the simply expanded
// forms and conservatively for the lazy ones, as the plain = form already
// did. This is make-specific: the shared hasAssignPrefix knows only NAME=
// and stays as it is for shell words.
func makeAssignment(text string) (name, value string, shell, ok bool) {
	text = strings.TrimSpace(text)
	// GNU make variable names may carry almost any punctuation
	// (a+b!=... and a(b)!=... run their values as shell text, as
	// do digit-led, dot-led and dash-led names, and an unbalanced
	// parenthesis is still a name), so the assignment boundary is
	// an = outside any $(...) or ${...} reference and outside a
	// balanced parenthesis in the name, not the end of an
	// identifier-shaped name. A name may not contain whitespace, a
	// comment marker, a rule colon or a semicolon outside a
	// reference: text carrying those before the = is a rule, a
	// recipe or a target, not an assignment. Inside a reference
	// they are part of the computed name, which make expands
	// while reading the assignment. Punctuation that is not part
	// of the operator stays in the name, so a+b=... assigns a+b
	// and a?b!=... assigns a?b through the shell operator.
	eq := makeAssignmentEq(text)
	if eq < 0 {
		return "", "", false, false
	}
	head := strings.TrimRight(text[:eq], " \t")
	op := "="
	name = head
	for _, suffix := range []string{":::", "::", ":", "!", "?", "+"} {
		if strings.HasSuffix(head, suffix) {
			op = suffix + "="
			name = strings.TrimRight(head[:len(head)-len(suffix)], " \t")
			break
		}
	}
	if name == "" || !makeNameValid(name) {
		return "", "", false, false
	}
	return name, strings.TrimSpace(text[eq+1:]), op == "!=", true
}

// makeAssignmentEq returns the index of the = that ends a make assignment
// head, or -1. An = inside a $(...) or ${...} reference, or inside a
// balanced parenthesis in the name (a(b=c)!=...), is part of the name.
// An unbalanced opening parenthesis never closes, so the first = outside
// a reference is the boundary there (a(b!=...).
func makeAssignmentEq(text string) int {
	refDepth, plainDepth := 0, 0
	firstRefFree := -1
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '$' && i+1 < len(text) && text[i+1] == '$':
			// An escaped $$ is a literal dollar, not a
			// reference opener: $$( opens no reference,
			// while $$$( still opens one at the third
			// dollar.
			i++
		case text[i] == '$' && i+1 < len(text) && (text[i+1] == '(' || text[i+1] == '{'):
			refDepth++
			i++
		case refDepth > 0 && (text[i] == '(' || text[i] == '{'):
			refDepth++
		case refDepth > 0 && (text[i] == ')' || text[i] == '}'):
			refDepth--
		case text[i] == '(' || text[i] == '{':
			plainDepth++
		case text[i] == ')' || text[i] == '}':
			if plainDepth > 0 {
				plainDepth--
			}
		case text[i] == '=' && refDepth == 0:
			if plainDepth == 0 {
				return i
			}
			if firstRefFree < 0 {
				firstRefFree = i
			}
		}
	}
	return firstRefFree
}

// makeNameValid reports whether name can be a make variable name: no
// whitespace, comment marker, rule colon or semicolon outside a
// $(...) or ${...} reference. Parentheses, balanced or not, are
// ordinary name characters.
func makeNameValid(name string) bool {
	refDepth := 0
	for i := 0; i < len(name); i++ {
		switch {
		case name[i] == '$' && i+1 < len(name) && name[i+1] == '$':
			i++
		case name[i] == '$' && i+1 < len(name) && (name[i+1] == '(' || name[i+1] == '{'):
			refDepth++
			i++
		case refDepth > 0 && (name[i] == '(' || name[i] == '{'):
			refDepth++
		case refDepth > 0 && (name[i] == ')' || name[i] == '}'):
			refDepth--
		case refDepth == 0 && strings.IndexByte(" \t#;:", name[i]) >= 0:
			return false
		}
	}
	return true
}

// makeEvalAssignment is makeAssignment for one --eval line, where an
// assignment may carry export, override, private or unexport prefixes,
// and may be target-specific (all: X!=..., %.o: a(b)!=...), which make
// expands when the target is built. GNU Make accepts the prefixes
// stacked, as in export override X!=..., so they are stripped until
// none matches.
func makeEvalAssignment(line string) (name, value string, shell, ok bool) {
	trimmed := stripMakeModifiers(strings.TrimSpace(line))
	if name, value, shell, ok = makeAssignment(trimmed); ok {
		return name, value, shell, true
	}
	// Target-specific assignment: a target list, a colon (or a
	// double colon) and then the assignment. A rule line whose
	// text after the colon is a prerequisite or a recipe is not
	// an assignment and stays one.
	colon := makeTargetColon(trimmed)
	if colon < 0 {
		return "", "", false, false
	}
	rest := strings.TrimSpace(trimmed[colon:])
	rest = strings.TrimPrefix(rest, "::")
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ":"))
	return makeAssignment(stripMakeModifiers(rest))
}

func stripMakeModifiers(trimmed string) string {
	for {
		stripped := false
		for _, prefix := range []string{"export ", "override ", "private ", "unexport "} {
			if rest, found := strings.CutPrefix(trimmed, prefix); found {
				trimmed = strings.TrimSpace(rest)
				stripped = true
				break
			}
		}
		if !stripped {
			return trimmed
		}
	}
}

// makeTargetColon returns the index of the colon that separates a target
// list from a target-specific assignment, or -1. A colon inside a
// reference or a balanced parenthesis in a target name, and the colon
// of a := assignment, do not count. A semicolon before the colon makes
// the line a recipe, not a target-specific assignment.
func makeTargetColon(text string) int {
	refDepth, plainDepth := 0, 0
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '$' && i+1 < len(text) && text[i+1] == '$':
			i++
		case text[i] == '$' && i+1 < len(text) && (text[i+1] == '(' || text[i+1] == '{'):
			refDepth++
			i++
		case refDepth > 0 && (text[i] == '(' || text[i] == '{'):
			refDepth++
		case refDepth > 0 && (text[i] == ')' || text[i] == '}'):
			refDepth--
		case text[i] == '(' || text[i] == '{':
			plainDepth++
		case text[i] == ')' || text[i] == '}':
			if plainDepth > 0 {
				plainDepth--
			}
		case refDepth == 0 && plainDepth == 0 && text[i] == ';':
			return -1
		case refDepth == 0 && plainDepth == 0 && text[i] == ':':
			if i+1 < len(text) && text[i+1] == '=' {
				return -1
			}
			return i
		}
	}
	return -1
}

// stripMakeComments removes make comments, an unescaped # outside quotes
// to the end of its line, from an --eval fragment. Make expands no
// $(shell ...) and defines no recipe inside a comment. A quoted # in a
// recipe is shell text, and what follows it still runs, so it stays.
func stripMakeComments(fragment string) string {
	lines := strings.Split(fragment, "\n")
	for i, line := range lines {
		var quote byte
		for j := 0; j < len(line); j++ {
			switch {
			case line[j] == '\\':
				j++
			case quote != 0 && line[j] == quote:
				quote = 0
			case quote == 0 && (line[j] == '\'' || line[j] == '"'):
				quote = line[j]
			case quote == 0 && line[j] == '#':
				lines[i] = line[:j]
				j = len(line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

// makeEvalChunks splits an --eval fragment into logical lines in source
// order. A line whose $(...) or ${...} reference is still open, and a
// line ending in a continuation backslash, continues on the next line,
// so a multiline $(shell ...) body stays one chunk with its assignment
// instead of being parsed as independent physical lines.
func makeEvalChunks(fragment string) []string {
	var chunks []string
	var cur strings.Builder
	depth := 0
	flush := func() {
		chunks = append(chunks, cur.String())
		cur.Reset()
	}
	for _, line := range strings.SplitAfter(fragment, "\n") {
		cur.WriteString(line)
		for i := 0; i < len(line); i++ {
			switch {
			case line[i] == '$' && i+1 < len(line) && line[i+1] == '$':
				// An escaped $$ opens no reference, so
				// the line does not continue into the
				// next assignment; $$$( still opens
				// one at the third dollar.
				i++
			case line[i] == '$' && i+1 < len(line) &&
				(line[i+1] == '(' || line[i+1] == '{'):
				depth++
				i++
			case depth > 0 && (line[i] == '(' || line[i] == '{'):
				depth++
			case depth > 0 && (line[i] == ')' || line[i] == '}'):
				depth--
			}
		}
		trimmed := strings.TrimRight(line, "\n")
		continued := strings.HasSuffix(trimmed, `\`) &&
			!strings.HasSuffix(trimmed, `\\`)
		if depth <= 0 && !continued {
			depth = 0
			flush()
		}
	}
	if cur.Len() > 0 {
		flush()
	}
	return chunks
}

// makeEvalRecipes returns the recipe texts an --eval fragment defines: the
// command after the semicolon of a rule line, and tab-indented recipe lines.
// A variable assignment line is not a rule, so a semicolon in its value is
// literal text and contributes nothing, and a comment line defines nothing.
// The caller strips comments first.
func makeEvalRecipes(fragment string) []string {
	var recipes []string
	for line := range strings.SplitSeq(fragment, "\n") {
		if strings.HasPrefix(line, "\t") {
			if recipe := strings.TrimLeft(strings.TrimSpace(line), "@-+"); recipe != "" {
				recipes = append(recipes, recipe)
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if _, _, _, isAssign := makeEvalAssignment(trimmed); isAssign {
			continue
		}
		semi := strings.IndexByte(trimmed, ';')
		if semi < 0 {
			continue
		}
		head := trimmed[:semi]
		if !strings.Contains(head, ":") {
			continue
		}
		if recipe := strings.TrimLeft(strings.TrimSpace(trimmed[semi+1:]), "@-+"); recipe != "" {
			recipes = append(recipes, recipe)
		}
	}
	return recipes
}
