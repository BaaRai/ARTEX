package intercept

import "strings"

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
	switch prog {
	case "ssh":
		payloads = sshCommandPayloads(rest)
	case "gdb":
		var texts []string
		var inferior [][]callWord
		texts, inferior = gdbCommandReadings(rest)
		for _, words := range inferior {
			readings = append(readings, queuedReading{words: words, text: joinRemoteWords(words)})
		}
		for _, text := range texts {
			payloads = append(payloads, commandTextPayload{text: text})
		}
	case "make", "gmake":
		var texts []string
		texts, truncated = makeCommandPayloads(rest)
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
	return readings, truncated, len(readings) > 0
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

// gdbCommandReadings returns the shell escapes in gdb -ex and -iex commands
// and, for --args, the inferior argv as a reading of its own. Option parsing
// mirrors gdbMatchesArgv (getopt_long_only, so single- and double-dash long
// options both apply). A -x script file and python or source directives are
// opaque and stay reads.
func gdbCommandReadings(rest []callWord) (payloads []string, readings [][]callWord) {
	seenPositional := false
	i := 0
	for i < len(rest) {
		if !rest[i].Literal {
			seenPositional = true
			i++
			continue
		}
		tok := rest[i].Value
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
			return nil, nil
		case "args":
			// After a positional program, --args names that
			// program's arguments, not a command of its own.
			if !seenPositional && i+1 < len(rest) {
				readings = append(readings, rest[i+1:])
			}
			return payloads, readings
		case "ex", "iex", "eval-command", "init-eval-command":
			if hasEq {
				if rest[i].raw && len(eqVal) >= 2 && (eqVal[0] == '\'' || eqVal[0] == '"') && eqVal[len(eqVal)-1] == eqVal[0] {
					eqVal = eqVal[1 : len(eqVal)-1]
				}
				payloads = append(payloads, gdbShellPayloads(eqVal)...)
				i++
				continue
			}
			if i+1 >= len(rest) {
				return payloads, readings
			}
			val, next := quotedWordText(rest, i+1)
			payloads = append(payloads, gdbShellPayloads(val)...)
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
	return payloads, readings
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
// runs was left unread.
func makeCommandPayloads(rest []callWord) (payloads []string, truncated bool) {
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
		if value, shell, ok := makeAssignment(text); ok {
			if shell {
				payloads = append(payloads, value)
			} else {
				addShellBodies(value)
			}
		}
	}
	addEval := func(fragment string) {
		// A comment runs nothing: strip it before looking for
		// $(shell ...) bodies, != assignments or recipes, so
		// comment text cannot classify as a command.
		clean := stripMakeComments(fragment)
		addShellBodies(clean)
		for line := range strings.SplitSeq(clean, "\n") {
			if value, shell, ok := makeEvalAssignment(line); ok && shell {
				payloads = append(payloads, value)
			}
		}
		payloads = append(payloads, makeEvalRecipes(clean)...)
	}
	endOpts := false
	pendingOperand := false
	for i := 0; i < len(rest); i++ {
		if pendingOperand {
			// The operand of -f, -C and their kin is a file or
			// directory name, even when it spells an assignment.
			pendingOperand = false
			if rest[i].raw && rest[i].Literal && unclosedQuote(rest[i].Value) {
				_, next := quotedJoinFrom(rest, i)
				i = next - 1
			}
			continue
		}
		if !rest[i].Literal {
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
		case makeOptionConsumesNext(tok):
			pendingOperand = true
		default:
			addAssignment(tok)
		}
	}
	return payloads, truncated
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

// makeAssignment parses a make variable assignment, returning its value and
// whether make runs that value as shell text directly (the != operator).
// The other operators, :=, ::=, :::=, ?=, += and =, expand $(shell ...)
// bodies in the value, immediately for the simply expanded forms and
// conservatively for the lazy ones, as the plain = form already did. This
// is make-specific: the shared hasAssignPrefix knows only NAME= and stays
// as it is for shell words.
func makeAssignment(text string) (value string, shell, ok bool) {
	text = strings.TrimSpace(text)
	i := 0
	for i < len(text) {
		c := text[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		// GNU Make permits digit-led, dot-led and dash-led
		// variable names, so 1!=..., .x!=... and, in --eval
		// text, -x!=... all run their value as shell text.
		if i == 0 && !isLetter && !isDigit && c != '.' && c != '-' {
			return "", false, false
		}
		if !isLetter && !isDigit && c != '-' && c != '.' {
			break
		}
		i++
	}
	if i == 0 {
		return "", false, false
	}
	rest := strings.TrimLeft(text[i:], " \t")
	for _, op := range []string{":::=", "::=", ":=", "!=", "?=", "+=", "="} {
		if value, found := strings.CutPrefix(rest, op); found {
			return strings.TrimSpace(value), op == "!=", true
		}
	}
	return "", false, false
}

// makeEvalAssignment is makeAssignment for one --eval line, where an
// assignment may carry export, override, private or unexport prefixes.
// GNU Make accepts them stacked, as in export override X!=..., so they
// are stripped until none matches.
func makeEvalAssignment(line string) (value string, shell, ok bool) {
	trimmed := strings.TrimSpace(line)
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
			break
		}
	}
	return makeAssignment(trimmed)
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
		if _, _, isAssign := makeEvalAssignment(trimmed); isAssign {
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
