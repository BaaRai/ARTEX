package intercept

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Printed request files: request text an echo or printf wrote to a file
// names no host until a later HTTP invocation consumes that file, on
// the same filesystem, as request input. The record therefore travels
// with the filesystem context that produced it: a nested local shell
// shares the map (its writes feed later local consumers, and it reads
// files written outside it), while an ssh remote command gets a fresh
// map, so a local file never describes a remote one and a remote write
// never feeds a local consumer. Only stdin crosses that boundary, as
// hosts and variable dependencies resolved where the redirect sits.
//
// A record holds the hosts printed into the file and the variables the
// print read, so consuming the file charges both: the destination in
// the text, and the assignment that supplied it through a variable.
// An unused file charges neither.
type printedFileRecord struct {
	hosts []string
	vars  map[string]bool
}

type printedFileState struct {
	files map[string]printedFileRecord
	// cwd is the directory relative names resolve against: "" for
	// the directory the command started in, a cleaned literal path
	// after a cd the guard can read, and printedUnknownCwd when a cd
	// target is only known when the command runs. A nested shell
	// clones the state, sharing the file map but not the cwd, so a
	// cd inside it keys its writes under its own directory without
	// moving the outer shell.
	cwd string
}

const printedUnknownCwd = "\x00unknown-cwd"

func newPrintedFileState() *printedFileState {
	return &printedFileState{files: map[string]printedFileRecord{}}
}

func (s *printedFileState) clone() *printedFileState {
	return &printedFileState{files: s.files, cwd: s.cwd}
}

// shellClassifyContext is what one classifyShellCommand call inherits
// from the statement that invoked it: the printed files of its
// filesystem, the request text already on its stdin (a heredoc, a
// here-string or a redirected file, resolved by the caller), and
// whether the invocation itself is conditional, so writes inside it
// merge with what may already be in a file instead of replacing it.
type shellClassifyContext struct {
	files       *printedFileState
	stdinHosts  []string
	stdinVars   []string
	conditional bool
	// budget bounds runner command text nesting across the whole
	// classification, shared by every nested shell and converted
	// reading.
	budget *runnerExpansionBudget
	// stdinConsumed, when set, reports back whether a real HTTP
	// consumer read the inherited stdin, so the caller can tell a
	// heredoc that fed a request from one a printed command merely
	// carried.
	stdinConsumed *bool
}

// resolvePrintedPath keys a file name for matching a producer with a
// consumer. Equivalent spellings of one file share a key: ./req.cfg,
// a/../req.cfg and $PWD/req.cfg are req.cfg in the current directory,
// and a relative name after a literal cd keys under that directory.
// Lexical cleaning can equate paths a symlink would separate; that
// over-collects a baseline in the safe direction, while the reverse
// (missing the destination) lets a mutation pass without one.
//
// unresolved reports that part of the path is only known when the
// command runs (a variable directory, a home-relative name, an
// unknown cwd). Such a name cannot be equated exactly, so lookup
// falls back to the base name rather than dropping the dependency.
func (s *printedFileState) resolvePrintedPath(name string) (key string, unresolved bool) {
	name = strings.TrimSpace(name)
	for _, prefix := range []string{"$PWD/", "${PWD}/"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			name = rest
			break
		}
	}
	if name == "$PWD" || name == "${PWD}" {
		name = "."
	}
	unresolved = strings.ContainsAny(name, "$*?[") || strings.HasPrefix(name, "~")
	cleaned := path.Clean(name)
	if path.IsAbs(cleaned) {
		return cleaned, unresolved
	}
	switch s.cwd {
	case "":
		return cleaned, unresolved
	case printedUnknownCwd:
		return printedUnknownCwd + "/" + cleaned, true
	default:
		if path.IsAbs(s.cwd) {
			return path.Join(s.cwd, cleaned), unresolved
		}
		return path.Join(s.cwd, cleaned), unresolved
	}
}

func printedKeyUnresolved(key string) bool {
	return strings.ContainsAny(key, "$*?[") || strings.HasPrefix(key, "~") ||
		strings.HasPrefix(key, printedUnknownCwd)
}

// lookup returns the records a consumer of name may be reading. An
// exact key match is the file itself. When either side cannot be
// resolved exactly, or one side is absolute and the other relative
// (the starting directory is not known, so /work/req.cfg may be the
// req.cfg a consumer names), records with the same base name are
// possible contents and are retained. Two literal relative names in
// different directories are different files and never match, and a
// name that is wholly a variable may be any printed file, so every
// record is retained for it, as is a record written through a wholly
// variable name for any consumer.
func (s *printedFileState) lookup(name string) []printedFileRecord {
	key, unresolved := s.resolvePrintedPath(name)
	if rec, ok := s.files[key]; ok {
		return []printedFileRecord{rec}
	}
	base := path.Base(key)
	var out []printedFileRecord
	for k, rec := range s.files {
		kBase := path.Base(k)
		switch {
		case strings.Contains(base, "$"):
			out = append(out, rec)
		case strings.Contains(kBase, "$"):
			out = append(out, rec)
		case kBase != base:
		case unresolved || printedKeyUnresolved(k):
			out = append(out, rec)
		case path.IsAbs(k) != path.IsAbs(key):
			out = append(out, rec)
		}
	}
	return out
}

func mergePrintedRecord(old printedFileRecord, hosts []string, vars []string) printedFileRecord {
	seen := map[string]bool{}
	for _, h := range old.hosts {
		seen[h] = true
	}
	for _, h := range hosts {
		if !seen[h] {
			seen[h] = true
			old.hosts = append(old.hosts, h)
		}
	}
	if old.vars == nil {
		old.vars = map[string]bool{}
	}
	for _, v := range vars {
		old.vars[v] = true
	}
	return old
}

// write records printed contents under name. An append, and a write
// that may not run (a conditional branch, a nested shell behind &&),
// merges with the possible earlier contents instead of replacing
// them: the shell may leave the earlier request in place, and its
// destination still needs a baseline. Only a guaranteed truncating
// write replaces.
func (s *printedFileState) write(name string, hosts []string, vars []string, appendOnly, conditional bool) {
	key, _ := s.resolvePrintedPath(name)
	if appendOnly || conditional {
		s.files[key] = mergePrintedRecord(s.files[key], hosts, vars)
		return
	}
	s.files[key] = mergePrintedRecord(printedFileRecord{}, hosts, vars)
}

// invalidate drops a record a truncating write outside a print
// command replaced with contents the guard cannot read: : > urls.txt
// leaves the file empty, so its earlier destination is no longer
// evidence. A conditional truncation may not run, and a truncation
// through an unresolved name may miss the recorded file, so both
// keep the possible earlier contents.
func (s *printedFileState) invalidate(name string, conditional bool) {
	if conditional {
		return
	}
	key, unresolved := s.resolvePrintedPath(name)
	if unresolved {
		return
	}
	delete(s.files, key)
}

// redirectFileName returns the file a redirect names, including a
// name built from a variable directory ($PWD/req.cfg, $DIR/req.cfg),
// whose base name still ties it to a consumer. A name built by a
// command or process substitution is not a file the guard can key.
func redirectFileName(r *syntax.Redirect) (string, bool) {
	if r == nil || r.Word == nil {
		return "", false
	}
	if w := callWordOf(r.Word); w.Literal {
		return w.Value, w.Value != ""
	}
	text := renderWordShallow(r.Word)
	if strings.Contains(text, "$(") || strings.Contains(text, "`") {
		return "", false
	}
	text = strings.Trim(text, `"'`)
	return text, text != ""
}

// stdinSource resolves what a statement's stdin carries: the last
// stdin redirect wins, as in the shell. A heredoc and a here-string
// carry their literal text and the variables it expands; an input
// redirect carries the printed record of the file it reads. present
// reports whether any stdin redirect was given, so a caller can fall
// back to inherited stdin only when none was.
func (s *printedFileState) stdinSource(stmt *syntax.Stmt) (hosts []string, vars []string, present bool) {
	if stmt == nil {
		return nil, nil, false
	}
	for _, redir := range stmt.Redirs {
		switch redir.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			if redir.Hdoc == nil {
				continue
			}
			hosts, vars, present = nil, collectParamRefs(redir.Hdoc), true
			extractHostsFromText(renderWordShallow(redir.Hdoc), func(h string) { hosts = append(hosts, h) })
		case syntax.WordHdoc:
			if redir.Word == nil {
				continue
			}
			hosts, vars, present = nil, collectParamRefs(redir.Word), true
			extractHostsFromText(renderWordShallow(redir.Word), func(h string) { hosts = append(hosts, h) })
		case syntax.RdrIn, syntax.RdrInOut:
			name, ok := redirectFileName(redir)
			if !ok {
				continue
			}
			hosts, vars, present = nil, nil, true
			for _, rec := range s.lookup(name) {
				hosts = append(hosts, rec.hosts...)
				for v := range rec.vars {
					vars = append(vars, v)
				}
			}
		}
	}
	return hosts, vars, present
}

// outputFileNames returns the files an HTTP invocation writes its
// response to (curl -o/--output, wget -O/--output-document), in the
// same bundled and abbreviated option grammar. Writing there
// replaces a printed request file with response contents the guard
// cannot read, so the caller invalidates the record after the
// invocation has read its own inputs.
func outputFileNames(prog string, rest []callWord) []string {
	var toks []string
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		text := w.Value
		if !w.Literal {
			if w.word != nil {
				text = strings.Trim(renderWordShallow(w.word), `"'`)
			} else {
				text = wordPrefix(w)
			}
		}
		if w.raw && unclosedQuote(text) {
			joined, next := quotedJoinFrom(rest, i)
			if len(joined) >= 2 && joined[len(joined)-1] == joined[0] {
				text = joined[1 : len(joined)-1]
			}
			i = next - 1
		}
		toks = append(toks, text)
	}
	var short byte
	var long string
	var longMin int
	switch strings.ToLower(wrapperProgramBase(prog)) {
	case "curl", "curlie":
		short, long, longMin = 'o', "output", 3
	case "wget", "wget2":
		short, long, longMin = 'O', "output-document", 7
	default:
		return nil
	}
	var out []string
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if tok == "--" {
			break
		}
		if name, ok := strings.CutPrefix(tok, "--"); ok {
			optName, optVal, eq := strings.Cut(name, "=")
			if optName == long || abbreviatedOption(optName, long, longMin) {
				if eq {
					out = append(out, optVal)
				} else if i+1 < len(toks) {
					out = append(out, toks[i+1])
					i++
				}
			}
			continue
		}
		if len(tok) < 2 || tok[0] != '-' {
			continue
		}
		for j := 1; j < len(tok); j++ {
			if tok[j] == short {
				if j+1 < len(tok) {
					out = append(out, tok[j+1:])
				} else if i+1 < len(toks) {
					out = append(out, toks[i+1])
					i++
				}
				break
			}
			// A value-taking option before it ends the bundle:
			// in -Ko the o is the config filename.
			if curlOptions.shortArgs[tok[j]] || curlOptions.shortData[tok[j]] ||
				wgetOptions.shortArgs[tok[j]] {
				break
			}
			if strings.IndexByte(curlNoArgShorts, tok[j]) < 0 && !wgetOptions.shortFlags[tok[j]] {
				break
			}
		}
	}
	return out
}

// consumeReadingInputs charges the printed destinations one actual
// HTTP invocation reads: the files its options name, looked up in
// its own filesystem context, and its stdin when an option reads
// stdin. A program that sends no request never reaches here, so
// option-shaped printed text (echo -K req.cfg) charges nothing, and
// a remote invocation looks in the remote map its caller gave it,
// never in the local one.
func consumeReadingInputs(ctx shellClassifyContext, prog string, rest []callWord) (hosts []string, vars []string) {
	if !httpClientProgs[strings.ToLower(wrapperProgramBase(prog))] {
		return nil, nil
	}
	files, stdin := consumedRequestInputs(prog, rest)
	if stdin {
		hosts = append(hosts, ctx.stdinHosts...)
		vars = append(vars, ctx.stdinVars...)
		if ctx.stdinConsumed != nil {
			*ctx.stdinConsumed = true
		}
	}
	if ctx.files == nil {
		return hosts, vars
	}
	for _, file := range files {
		for _, rec := range ctx.files.lookup(file) {
			hosts = append(hosts, rec.hosts...)
			for v := range rec.vars {
				vars = append(vars, v)
			}
		}
	}
	return hosts, vars
}

// consumedRequestInputs reads one HTTP client's argument list for the
// inputs it reads its request from, in the client's own option
// grammar: bundled short options (curl -sK req.cfg, where a K behind
// a value-taking option is that option's value, not the config
// option), abbreviated long options (curl --conf), attached and
// =-joined values, and each option's file rules. A data value is a
// file only in its @file form, --data-raw and --form-string values
// are always literal, and a form value is a file only as name=@file,
// so curl -d urls.txt sends the literal body and charges no printed
// host. Output options are consumed by arity and never read as
// inputs. Words are the decoded arguments, so a quoted filename with
// a space stays one word; raw child words rejoin a quoted value the
// splitter spread over several words.
func consumedRequestInputs(prog string, rest []callWord) (files []string, stdin bool) {
	toks := make([]string, 0, len(rest))
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		text := w.Value
		if !w.Literal {
			if w.word != nil {
				text = strings.Trim(renderWordShallow(w.word), `"'`)
			} else {
				text = wordPrefix(w)
			}
		}
		if w.raw && unclosedQuote(text) {
			joined, next := quotedJoinFrom(rest, i)
			if len(joined) >= 2 && joined[len(joined)-1] == joined[0] {
				text = joined[1 : len(joined)-1]
			}
			i = next - 1
		}
		toks = append(toks, text)
	}
	addFile := func(v string) {
		if v == "-" {
			stdin = true
			return
		}
		if v != "" {
			files = append(files, v)
		}
	}
	addAtFile := func(v string) {
		if rest, ok := strings.CutPrefix(v, "@"); ok {
			addFile(rest)
		}
	}
	addFormFile := func(v string) {
		if _, rest, ok := strings.Cut(v, "=@"); ok {
			if file, _, cut := strings.Cut(rest, ";"); cut {
				rest = file
			}
			addFile(rest)
		}
	}
	// kind classifies an input option's value: a plain filename, an
	// @file, a form name=@file, or a literal that is never a file.
	type inputKind int
	const (
		kindFile inputKind = iota
		kindAtFile
		kindFormFile
		kindLiteral
	)
	addValue := func(kind inputKind, v string) {
		switch kind {
		case kindFile:
			addFile(v)
		case kindAtFile:
			addAtFile(v)
		case kindFormFile:
			addFormFile(v)
		}
	}
	prog = strings.ToLower(wrapperProgramBase(prog))
	switch prog {
	case "curl", "curlie":
		shortKind := map[byte]inputKind{'K': kindFile, 'T': kindFile, 'd': kindAtFile, 'F': kindFormFile}
		longKind := []struct {
			name string
			min  int
			kind inputKind
		}{
			{"config", 4, kindFile},
			{"upload-file", 2, kindFile},
			{"json", 2, kindAtFile},
			{"url-query", 4, kindAtFile},
			{"data", 5, kindAtFile},
			{"data-ascii", 6, kindAtFile},
			{"data-binary", 6, kindAtFile},
			{"data-urlencode", 6, kindAtFile},
			{"data-raw", 6, kindLiteral},
			{"form", 5, kindFormFile},
			{"form-string", 5, kindLiteral},
		}
		for i := 0; i < len(toks); i++ {
			tok := toks[i]
			if tok == "--" {
				break
			}
			if name, ok := strings.CutPrefix(tok, "--"); ok {
				optName, optVal, eq := strings.Cut(name, "=")
				base := optName
				for {
					if rest, ok := strings.CutPrefix(base, "expand-"); ok {
						base = rest
						continue
					}
					break
				}
				matched := false
				for _, lk := range longKind {
					if base == lk.name || abbreviatedOption(base, lk.name, lk.min) {
						matched = true
						if eq {
							addValue(lk.kind, optVal)
						} else if i+1 < len(toks) {
							addValue(lk.kind, toks[i+1])
							i++
						}
						break
					}
				}
				if !matched && !eq && longOptionTakesValue(curlOptions, optName) {
					i++
				}
				continue
			}
			if len(tok) < 2 || tok[0] != '-' {
				continue
			}
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if kind, ok := shortKind[ch]; ok {
					if j+1 < len(tok) {
						addValue(kind, tok[j+1:])
					} else if i+1 < len(toks) {
						addValue(kind, toks[i+1])
						i++
					}
					break
				}
				if curlOptions.shortArgs[ch] || curlOptions.shortData[ch] {
					if j == len(tok)-1 {
						i++
					}
					break
				}
				if strings.IndexByte(curlNoArgShorts, ch) < 0 {
					break
				}
			}
		}
	case "wget", "wget2":
		longKind := []struct {
			name string
			min  int
		}{
			{"input-file", 5},
			{"post-file", 6},
			{"body-file", 6},
			{"config", 4},
		}
		for i := 0; i < len(toks); i++ {
			tok := toks[i]
			if tok == "--" {
				break
			}
			if name, ok := strings.CutPrefix(tok, "--"); ok {
				optName, optVal, eq := strings.Cut(name, "=")
				matched := false
				for _, lk := range longKind {
					if optName == lk.name || abbreviatedOption(optName, lk.name, lk.min) {
						matched = true
						if eq {
							addFile(optVal)
						} else if i+1 < len(toks) {
							addFile(toks[i+1])
							i++
						}
						break
					}
				}
				if !matched && !eq && longOptionTakesValue(wgetOptions, optName) {
					i++
				}
				continue
			}
			if len(tok) < 2 || tok[0] != '-' {
				continue
			}
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if ch == 'i' {
					if j+1 < len(tok) {
						addFile(tok[j+1:])
					} else if i+1 < len(toks) {
						addFile(toks[i+1])
						i++
					}
					break
				}
				if wgetOptions.shortArgs[ch] {
					if j == len(tok)-1 {
						i++
					}
					break
				}
				if !wgetOptions.shortFlags[ch] {
					break
				}
			}
		}
	case "sqlmap", "sqlmap.py":
		for i := 0; i < len(toks); i++ {
			tok := toks[i]
			if tok == "--" {
				break
			}
			if name, ok := strings.CutPrefix(tok, "--"); ok {
				if optName, optVal, eq := strings.Cut(name, "="); optName == "request-file" {
					if eq {
						addFile(optVal)
					} else if i+1 < len(toks) {
						addFile(toks[i+1])
						i++
					}
				}
				continue
			}
			if tok == "-r" && i+1 < len(toks) {
				addFile(toks[i+1])
				i++
			} else if strings.HasPrefix(tok, "-r") && len(tok) > 2 {
				addFile(tok[2:])
			}
		}
	case "ffuf":
		for i := 0; i < len(toks); i++ {
			tok := toks[i]
			if tok == "--" {
				break
			}
			value := ""
			switch {
			case tok == "-w" && i+1 < len(toks):
				value = toks[i+1]
				i++
			case strings.HasPrefix(tok, "-w") && len(tok) > 2 && tok[1] == 'w':
				value = tok[2:]
			}
			if value != "" {
				// -w wordlist.txt:FUZZ names the keyword after
				// the colon; the file is what precedes it.
				if file, keyword, cut := strings.Cut(value, ":"); cut &&
					keyword == strings.ToUpper(keyword) {
					value = file
				}
				addFile(value)
			}
		}
	default:
		// Other HTTP clients (HTTPie and kin) read a request body
		// from an @file argument or a name=@file field.
		for _, tok := range toks {
			if strings.HasPrefix(tok, "@") {
				addAtFile(tok)
			} else if strings.Contains(tok, "=@") {
				addFormFile(tok)
			}
		}
	}
	return files, stdin
}
