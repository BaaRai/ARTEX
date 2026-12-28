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
// a read-only first command does not hide a mutating second one. ok is false
// when the invocation carries no explicit command, and the program then
// classifies as itself.
func commandTextReadings(prog string, rest []callWord) (readings [][]callWord, ok bool) {
	var payloads []string
	switch prog {
	case "ssh":
		payloads = sshCommandPayloads(rest)
	case "gdb":
		payloads, readings = gdbCommandReadings(rest)
	case "make", "gmake":
		payloads = makeCommandPayloads(rest)
	default:
		return nil, false
	}
	for _, payload := range payloads {
		if strings.TrimSpace(payload) != "" {
			readings = append(readings, shellTextReading(payload))
		}
	}
	return readings, len(readings) > 0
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
// the index after it. On the direct path the value is one literal word. In a
// find or parallel child the words arrive split on spaces with their quotes
// kept, so a quoted value spreads over several words: they are rejoined and
// the outer quotes removed, which is the text the program receives.
func quotedWordText(rest []callWord, i int) (string, int) {
	text := commandWordText(rest[i])
	if len(text) < 2 || (text[0] != '\'' && text[0] != '"') {
		return text, i + 1
	}
	joined, next := quotedJoinFrom(rest, i)
	if len(joined) >= 2 && joined[len(joined)-1] == joined[0] {
		return joined[1 : len(joined)-1], next
	}
	return text, i + 1
}

// quotedJoinFrom rejoins the words from rest[i] while a quote opened in them
// is still unclosed, returning the joined text and the index after it.
func quotedJoinFrom(rest []callWord, i int) (string, int) {
	joined := commandWordText(rest[i])
	for j := i; j+1 < len(rest); j++ {
		if strings.Count(joined, "'")%2 == 0 && strings.Count(joined, "\"")%2 == 0 {
			return joined, j + 1
		}
		joined += " " + commandWordText(rest[j+1])
	}
	return joined, len(rest)
}

// unclosedQuote reports whether s opens a quote it does not close, the shape
// a quoted value takes after the child word splitter.
func unclosedQuote(s string) bool {
	return strings.Count(s, "'")%2 == 1 || strings.Count(s, "\"")%2 == 1
}

// attachedOptionText returns the value of an option whose value is attached
// to the option word itself (--eval=..., -E...), rejoining a quoted value
// that the child word splitter spread over several words.
func attachedOptionText(rest []callWord, i, prefixLen int) (string, int) {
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
func sshCommandPayloads(rest []callWord) []string {
	var payloads []string
	seenDest := false
	endOpts := false
	for i := 0; i < len(rest); i++ {
		if !rest[i].Literal {
			if !seenDest {
				seenDest = true
				continue
			}
			return append(payloads, joinRemoteWords(rest[i:]))
		}
		tok := rest[i].Value
		if strings.HasPrefix(tok, "-") && unclosedQuote(tok) {
			joined, next := quotedJoinFrom(rest, i)
			tok, i = joined, next-1
		}
		if tok == "--" && !endOpts {
			if seenDest {
				return append(payloads, joinRemoteWords(rest[i+1:]))
			}
			endOpts = true
			continue
		}
		if endOpts || !strings.HasPrefix(tok, "-") || tok == "-" {
			if !seenDest {
				seenDest = true
				continue
			}
			return append(payloads, joinRemoteWords(rest[i:]))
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
					j = len(flags)
				} else if i+1 < len(rest) {
					val, _ = quotedWordText(rest, i+1)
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
// the options that run a command. It mirrors sshOptionMatches.
func sshOptionCommandPayload(opt string) (string, bool) {
	opt = strings.TrimSpace(opt)
	sep := strings.IndexAny(opt, "= \t")
	if sep <= 0 {
		return "", false
	}
	key := strings.TrimSpace(opt[:sep])
	val := strings.TrimLeft(strings.TrimSpace(opt[sep+1:]), "= \t")
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	switch strings.ToLower(key) {
	case "proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		if val == "" || strings.EqualFold(val, "none") {
			return "", false
		}
		return val, true
	}
	return "", false
}

// gdbCommandReadings returns the shell escapes in gdb -ex and -iex commands
// and, for --args, the inferior argv as a reading of its own. Option parsing
// mirrors gdbMatchesArgv (getopt_long_only, so single- and double-dash long
// options both apply). A -x script file and python or source directives are
// opaque and stay reads.
func gdbCommandReadings(rest []callWord) (payloads []string, readings [][]callWord) {
	i := 0
	for i < len(rest) {
		if !rest[i].Literal {
			i++
			continue
		}
		tok := rest[i].Value
		if unclosedQuote(tok) {
			joined, next := quotedJoinFrom(rest, i)
			tok, i = joined, next-1
		}
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		opt := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
		name, eqVal, hasEq := strings.Cut(opt, "=")
		switch name {
		case "v", "version", "h", "help", "configuration":
			return nil, nil
		case "args":
			if i+1 < len(rest) {
				readings = append(readings, rest[i+1:])
			}
			return payloads, readings
		case "ex", "iex", "eval-command", "init-eval-command":
			if hasEq {
				if len(eqVal) >= 2 && (eqVal[0] == '\'' || eqVal[0] == '"') && eqVal[len(eqVal)-1] == eqVal[0] {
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
// makefile, and the recipes an --eval fragment defines. A target name or an
// option value carrying $(shell ...) is literal text to make and does not
// run, so only those two shapes are read. Recipes from a makefile stay
// opaque, as does a plain target.
func makeCommandPayloads(rest []callWord) []string {
	var payloads []string
	remExprs := maxMakeShellExprs
	remBytes := maxMakeShellBytes
	addShellBodies := func(text string) {
		exprs, _ := extractMakeShellExprs(text, remExprs, remBytes)
		for _, body := range exprs {
			remExprs--
			remBytes -= len(body)
			payloads = append(payloads, body)
		}
	}
	for i := 0; i < len(rest); i++ {
		if !rest[i].Literal {
			continue
		}
		tok := rest[i].Value
		if len(tok) > 0 && (tok[0] == '\'' || tok[0] == '"') {
			// A quoted assignment in a child: rejoin it and read
			// the assignment make receives.
			val, next := quotedWordText(rest, i)
			if hasAssignPrefix(val) {
				addShellBodies(val)
			}
			i = next - 1
			continue
		}
		switch {
		case tok == "--eval" || tok == "-E":
			if i+1 < len(rest) {
				val, next := quotedWordText(rest, i+1)
				addShellBodies(val)
				payloads = append(payloads, makeEvalRecipes(val)...)
				i = next - 1
			}
		case strings.HasPrefix(tok, "--eval="):
			val, next := attachedOptionText(rest, i, len("--eval="))
			addShellBodies(val)
			payloads = append(payloads, makeEvalRecipes(val)...)
			i = next - 1
		case strings.HasPrefix(tok, "-E") && len(tok) > 2:
			val, next := attachedOptionText(rest, i, len("-E"))
			addShellBodies(val)
			payloads = append(payloads, makeEvalRecipes(val)...)
			i = next - 1
		case hasAssignPrefix(tok):
			addShellBodies(tok)
		}
	}
	return payloads
}

// makeEvalRecipes returns the recipe texts an --eval fragment defines: the
// command after the semicolon of a rule line, and tab-indented recipe lines.
// A variable assignment line is not a rule, so a semicolon in its value is
// literal text and contributes nothing.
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
		semi := strings.IndexByte(trimmed, ';')
		if semi < 0 {
			continue
		}
		head := trimmed[:semi]
		colon := strings.IndexByte(head, ':')
		if colon < 0 {
			continue
		}
		if eq := strings.IndexByte(head, '='); eq >= 0 && eq < colon {
			continue
		}
		if recipe := strings.TrimLeft(strings.TrimSpace(trimmed[semi+1:]), "@-+"); recipe != "" {
			recipes = append(recipes, recipe)
		}
	}
	return recipes
}
