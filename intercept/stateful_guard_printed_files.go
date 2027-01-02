package intercept

import (
	"path"
	"sort"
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
// An unused file charges neither. Contents a later write may or may
// not have replaced (a named output file a failed request leaves
// unchanged, a truncation through a path a symlink could redirect)
// are possible contents: a mutating consumer still charges them, so
// its baseline cannot be skipped, while a read-only consumer does
// not credit them as baseline evidence for a request that may never
// have been sent to that host. seq orders writes, so an alias write
// after an exact record counts and one the exact write superseded
// does not.
type printedFileRecord struct {
	hosts         []string
	possibleHosts []string
	// text is the printed contents themselves, when the guard
	// can read them, so a shell or interpreter later running the
	// file as script source is judged by the request the script
	// makes, not by every host its text names. possibleText is
	// the same for contents a write may not have landed.
	text         string
	possibleText string
	// vars and possibleVars map a variable the print read to the
	// write that added it, so the caller can capture the producing
	// assignment's hosts once, at the write, and not resolve the
	// name again against a later assignment.
	vars         map[string]printedVarRef
	possibleVars map[string]printedVarRef
	seq          int
	// truncSeq is the write sequence of the last guaranteed exact
	// truncation of this file, or 0 when no write is known to have
	// truncated it. Only that truncation supersedes an earlier
	// alias or uncertain write: an append, a conditional write or
	// a write through a path a symlink could redirect leaves the
	// earlier contents in place wherever they landed, so those
	// records stay until a guaranteed exact truncation.
	truncSeq int
	// uncertain marks a record written through a path a symlink
	// could redirect (a/../req.cfg): the file it landed in may
	// be in any directory, so it is keyed apart from the exact
	// record and matches a consumer of the same base name in any
	// directory, as possible contents only.
	uncertain bool
}

const printedUncertainPrefix = "\x00uncertain/"

// printedVarRef is one variable dependency of a printed file: the
// write sequence that added it, and the classification depth whose
// assignments were checked for the producing assignment without
// resolving it (parentDepth, -1 while unchecked). A consumer at or
// below that depth reads a value from outside that shell, so its
// use must not keep alive an assignment made after the write.
type printedVarRef struct {
	seq         int
	parentDepth int
	// resolved marks a dependency whose producing assignment was
	// captured into the record at the write. It stays on the
	// record so consumption still records an external use, which
	// drops a later assignment of the same name instead of
	// charging its host for a file written before it.
	resolved bool
}

// printedVarUse is a consumed printed-file variable dependency.
type printedVarUse struct {
	name        string
	parentDepth int
	resolved    bool
}

type printedFileState struct {
	files map[string]printedFileRecord
	seq   *int
	// depth is the classification depth currently writing through
	// this state, set by classifyShellCommandCtx.
	depth int
	// cwd is the directory relative names resolve against: "" for
	// the directory the command started in, a cleaned literal path
	// after a cd the guard can read, and printedUnknownCwd when a cd
	// target is only known when the command runs. A nested shell
	// clones the state, sharing the file map but not the cwd, so a
	// cd inside it keys its writes under its own directory without
	// moving the outer shell.
	cwd string
	// textBudget bounds the script text retained across the whole
	// classification. It is shared by every clone and by a fresh
	// remote map, so copying contents between files or across a
	// converted reading cannot reset it.
	textBudget *retainedTextBudget
}

const printedUnknownCwd = "\x00unknown-cwd"

// Retained script text is evidence the classifier copies from file
// to file: cat f f > g doubles it, and repeating that doubling
// through a short command allocates exponentially before the tool
// ever runs. Two bounds keep that allocation linear in the command
// instead: one content (a file record, a pipe stage, a stdin
// source) retains at most maxRetainedTextBytes, and stored contents
// across one classification retain at most
// maxClassificationTextBytes in total. Overflow truncates the
// retained copy but never silently: the budget records it, the
// classification reports incomplete, and the hosts extracted from
// the full text travel with the record separately, so a consumer
// still charges its destination and no read-only baseline is
// credited from text the guard could not fully inspect.
const (
	maxRetainedTextBytes       = 64 << 10
	maxClassificationTextBytes = 1 << 20
)

type retainedTextBudget struct {
	remaining int
	overflow  bool
}

func newRetainedTextBudget() *retainedTextBudget {
	return &retainedTextBudget{remaining: maxClassificationTextBytes}
}

// joinRetainedText appends src to dst as retained contents, with the
// newline separator the record joins have always used, bounded by
// the per-content cap and, when charge is set, by the
// classification-wide budget. Stored contents charge the budget for
// the bytes they add; a transient copy made only to hand contents
// to a consumer is capped but not charged, so looking the same
// record up repeatedly cannot exhaust the budget on its own. Any
// truncation sets overflow, which the caller surfaces as an
// incomplete classification.
func joinRetainedText(budget *retainedTextBudget, dst, src string, charge bool) string {
	if src == "" {
		return dst
	}
	joined := src
	if dst != "" {
		joined = dst + "\n" + src
	}
	limit := maxRetainedTextBytes
	if charge && budget != nil && len(dst)+budget.remaining < limit {
		// The budget charges the bytes this join adds, so
		// the retained total may grow by at most what
		// remains of it.
		limit = len(dst) + budget.remaining
	}
	if len(joined) > limit {
		if budget != nil {
			budget.overflow = true
		}
		if limit <= 0 {
			joined = ""
		} else {
			joined = joined[:limit]
		}
	}
	if charge && budget != nil {
		if added := len(joined) - len(dst); added > 0 {
			budget.remaining -= added
			if budget.remaining < 0 {
				budget.remaining = 0
			}
		}
	}
	return joined
}

// capRetainedText bounds one retained content that was constructed
// whole (printed output, a heredoc) rather than joined, charging
// the budget for what is kept.
func capRetainedText(budget *retainedTextBudget, text string) string {
	return joinRetainedText(budget, "", text, true)
}

func (s *printedFileState) budget() *retainedTextBudget {
	if s.textBudget == nil {
		s.textBudget = newRetainedTextBudget()
	}
	return s.textBudget
}

func (s *printedFileState) textOverflow() bool {
	return s != nil && s.textBudget != nil && s.textBudget.overflow
}

func newPrintedFileState() *printedFileState {
	return &printedFileState{
		files: map[string]printedFileRecord{}, seq: new(int),
		textBudget: newRetainedTextBudget(),
	}
}

func (s *printedFileState) clone() *printedFileState {
	if s.seq == nil {
		s.seq = new(int)
	}
	return &printedFileState{
		files: s.files, cwd: s.cwd, seq: s.seq, depth: s.depth,
		textBudget: s.budget(),
	}
}

func (s *printedFileState) nextSeq() int {
	if s.seq == nil {
		s.seq = new(int)
	}
	*s.seq++
	return *s.seq
}

// shellClassifyContext is what one classifyShellCommand call inherits
// from the statement that invoked it: the printed files of its
// filesystem, the request text already on its stdin (a heredoc, a
// here-string or a redirected file, resolved by the caller), and
// whether the invocation itself may not run, so writes inside it
// are only possible contents instead of replacing what is there.
type shellClassifyContext struct {
	files                     *printedFileState
	stdinHosts                []string
	stdinPossibleHosts        []string
	stdinText                 string
	stdinPossibleText         string
	stdinVars                 []string
	stdinPossibleVars         []string
	stdinExternalVars         []printedVarUse
	stdinPossibleExternalVars []printedVarUse
	conditional               bool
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
// consumer. Equivalent spellings of one file share a key: ./req.cfg
// and $PWD/req.cfg are req.cfg in the current directory, and a
// relative name after a literal cd keys under that directory.
//
// unresolved reports that part of the path is only known when the
// command runs (a variable directory, a home-relative name, an
// unknown cwd). Such a name cannot be equated exactly, so lookup
// falls back to the base name rather than dropping the dependency.
//
// uncertain reports that lexical cleaning cancelled a named component
// against a following .. (a/../req.cfg). If a is a symlink, that path
// names a different file than the cleaned key, so equivalence with
// the key is only possible: a write through it merges as possible
// contents, an invalidation through it retains possible contents,
// and a consumer through it charges possible contents only.
func (s *printedFileState) resolvePrintedPath(name string) (key string, unresolved, uncertain bool) {
	// Whitespace in a decoded name is part of the filename:
	// 'req.cfg ' and req.cfg are different files, so truncating
	// one must not drop the record of the other. Nothing here
	// trims it.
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
	uncertain = pathCancelsNamedComponent(name)
	cleaned := path.Clean(name)
	if path.IsAbs(cleaned) {
		return cleaned, unresolved, uncertain
	}
	switch s.cwd {
	case "":
		return cleaned, unresolved, uncertain
	case printedUnknownCwd:
		return printedUnknownCwd + "/" + cleaned, true, uncertain
	default:
		return path.Join(s.cwd, cleaned), unresolved, uncertain
	}
}

// pathCancelsNamedComponent reports whether cleaning name cancels a
// named directory component against a .. component, the spelling a
// symlink in that component would redirect elsewhere.
func pathCancelsNamedComponent(name string) bool {
	var stack []string
	for _, comp := range strings.Split(name, "/") {
		switch comp {
		case "", ".":
		case "..":
			if len(stack) > 0 && stack[len(stack)-1] != ".." {
				return true
			}
			stack = append(stack, comp)
		default:
			stack = append(stack, comp)
		}
	}
	return false
}

func printedKeyUnresolved(key string) bool {
	return strings.ContainsAny(key, "$*?[") || strings.HasPrefix(key, "~") ||
		strings.HasPrefix(key, printedUnknownCwd)
}

// printedMayMatch reports whether a record keyed k may be the file a
// consumer keys as key: when either side cannot be resolved exactly,
// or one side is absolute and the other relative (the starting
// directory is not known, so /work/req.cfg may be the req.cfg a
// consumer names), records with the same base name are possible
// contents. Two literal relative names in different directories are
// different files and never match, unless either side is uncertain:
// a write through a/../req.cfg may have landed in any directory a
// symlink in a points into, and a consumer through a/../req.cfg may
// read from any of them, so an uncertain side matches the same base
// name across directories. A name that is wholly a variable may be
// any printed file, as may a record written through a wholly
// variable name for any consumer.
func printedMayMatch(key string, unresolved, uncertain bool, k string, rec printedFileRecord) bool {
	base, kBase := path.Base(key), path.Base(k)
	switch {
	case strings.Contains(base, "$"), strings.Contains(kBase, "$"):
		return true
	case kBase != base:
		return false
	case uncertain || rec.uncertain:
		return true
	case unresolved || printedKeyUnresolved(k):
		return true
	default:
		return path.IsAbs(strings.TrimPrefix(k, printedUncertainPrefix)) != path.IsAbs(key)
	}
}

// lookup returns the records a consumer of name may be reading, in
// write order. An exact key match is the file itself, and only that
// established match keeps its certain contents: a record matched
// only because a directory on either side is indeterminate (a
// variable directory, an unknown cwd, an absolute name against a
// relative one) may name a different file, so its copy stays
// possible until read recording, where a mutating consumer charges
// it and a read-only one does not credit it. An exact match does
// not exclude a later write through a name that may alias it
// ($DIR/req.cfg after req.cfg): that write may have replaced the
// exact contents, so both records count, the alias as possible. An
// alias or uncertain write a guaranteed exact truncation superseded
// does not count for that exact consumer: if it named this file,
// the truncation replaced it, and if it named another, the consumer
// does not read it. An append or a conditional write supersedes
// nothing, so the earlier alias record counts however late the
// exact record was last written. A consumer through a path a
// symlink could redirect may read a file in another directory, so
// no exact truncation supersedes a record for it, and it charges
// every record as possible contents only, as does a record written
// through such a path wherever it is consumed.
func (s *printedFileState) lookup(name string) []printedFileRecord {
	key, unresolved, uncertain := s.resolvePrintedPath(name)
	exact, hasExact := s.files[key]
	type match struct {
		rec   printedFileRecord
		exact bool
	}
	var matches []match
	if hasExact {
		// The same unresolved spelling is not the same file:
		// $DIR/urls.txt written under one DIR value and read
		// under another keys identically here, so that match
		// stays possible. A mutating consumer still charges
		// it; a read-only one does not credit it.
		matches = append(matches, match{rec: exact, exact: !unresolved})
	}
	for k, rec := range s.files {
		if k == key || !printedMayMatch(key, unresolved, uncertain, k, rec) {
			continue
		}
		if hasExact && !uncertain && rec.seq <= exact.truncSeq {
			continue
		}
		matches = append(matches, match{rec: rec})
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].rec.seq < matches[j].rec.seq })
	out := make([]printedFileRecord, 0, len(matches))
	for _, m := range matches {
		if uncertain || m.rec.uncertain || !m.exact {
			m.rec = markPossibleRecord(s.budget(), m.rec, false)
		}
		out = append(out, m.rec)
	}
	return out
}

// markPossibleRecord demotes a copy of a record's certain contents
// to possible contents, for a write or invalidation that may not
// have replaced the file a consumer later reads, or a match that
// is only possible. The stored record is left untouched, so an
// established consumer of the same file still reads it as certain.
func markPossibleRecord(budget *retainedTextBudget, rec printedFileRecord, charge bool) printedFileRecord {
	rec.possibleHosts = appendUniqueStrings(
		append([]string(nil), rec.possibleHosts...), rec.hosts...)
	rec.hosts = nil
	if rec.text != "" {
		rec.possibleText = joinRetainedText(budget, rec.possibleText, rec.text, charge)
		rec.text = ""
	}
	if len(rec.possibleVars) > 0 {
		copied := make(map[string]printedVarRef, len(rec.possibleVars))
		for v, ref := range rec.possibleVars {
			copied[v] = ref
		}
		rec.possibleVars = copied
	}
	if len(rec.vars) > 0 && rec.possibleVars == nil {
		rec.possibleVars = map[string]printedVarRef{}
	}
	for v, ref := range rec.vars {
		if _, ok := rec.possibleVars[v]; !ok {
			rec.possibleVars[v] = ref
		}
	}
	rec.vars = nil
	return rec
}

func appendUniqueStrings(dst []string, src ...string) []string {
	seen := map[string]bool{}
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

// appendUniqueExternalVars dedupes copied variable dependencies,
// so cat f f doubling cannot double the dependency list either.
func appendUniqueExternalVars(dst []printedVarUse, src ...printedVarUse) []printedVarUse {
	for _, v := range src {
		if !slicesContainsExternalVar(dst, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

func slicesContainsExternalVar(list []printedVarUse, v printedVarUse) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func mergePrintedRecord(budget *retainedTextBudget, old printedFileRecord, hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, seq int, text, possibleText string) printedFileRecord {
	old.hosts = appendUniqueStrings(old.hosts, hosts...)
	old.possibleHosts = appendUniqueStrings(old.possibleHosts, possibleHosts...)
	old.text = joinRetainedText(budget, old.text, text, true)
	old.possibleText = joinRetainedText(budget, old.possibleText, possibleText, true)
	if len(vars) > 0 && old.vars == nil {
		old.vars = map[string]printedVarRef{}
	}
	for _, v := range vars {
		// A later write reading the same variable copies the
		// value it holds then, which may come from a newer
		// assignment than the first write captured. Refresh
		// the reference to this write so capture runs again
		// for the appended value; hosts captured from the
		// earlier value stay on the record.
		if ref, ok := old.vars[v]; !ok || ref.seq < seq {
			old.vars[v] = printedVarRef{seq: seq, parentDepth: -1}
		}
	}
	if len(possibleVars) > 0 && old.possibleVars == nil {
		old.possibleVars = map[string]printedVarRef{}
	}
	for _, v := range possibleVars {
		if ref, ok := old.possibleVars[v]; !ok || ref.seq < seq {
			old.possibleVars[v] = printedVarRef{seq: seq, parentDepth: -1}
		}
	}
	if len(externalVars) > 0 && old.vars == nil {
		old.vars = map[string]printedVarRef{}
	}
	for _, v := range externalVars {
		if _, ok := old.vars[v.name]; !ok {
			// The dependency was capture-checked at the
			// original write; keep that sequence so a later
			// assignment is not resolved into this record.
			old.vars[v.name] = printedVarRef{seq: 0, parentDepth: v.parentDepth, resolved: v.resolved}
		}
	}
	if len(possibleExternalVars) > 0 && old.possibleVars == nil {
		old.possibleVars = map[string]printedVarRef{}
	}
	for _, v := range possibleExternalVars {
		if _, ok := old.possibleVars[v.name]; !ok {
			old.possibleVars[v.name] = printedVarRef{seq: 0, parentDepth: v.parentDepth, resolved: v.resolved}
		}
	}
	return old
}

// write records printed contents under name. An append, and a write
// that may not run (a conditional branch, a nested shell behind &&),
// merges with the possible earlier contents instead of replacing
// them: the shell may leave the earlier request in place, and its
// destination still needs a baseline, and neither supersedes an
// earlier alias or uncertain record. A write through a path a
// symlink could redirect may have landed in another directory, so
// it is keyed apart from the exact record as possible contents a
// consumer of the same base name in any directory may read; a
// guaranteed truncation through such a path may also have emptied
// any of those files, so their earlier contents demote to possible.
// Only a guaranteed truncating write through an equivalent path
// replaces the exact record and supersedes earlier alias and
// uncertain records for that exact consumer.
func (s *printedFileState) write(name string, hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, appendOnly, conditional bool, text, possibleText string) {
	if conditional {
		// The write may not run, so what it would print is
		// only possible contents: a mutating consumer still
		// charges it, and a read-only consumer does not credit
		// a host the skipped print never sent a request to.
		// External dependencies demote with the rest of this
		// write's inputs. Earlier contents demote below when
		// this write would replace rather than append.
		possibleHosts = append(possibleHosts, hosts...)
		hosts = nil
		possibleVars = append(possibleVars, vars...)
		vars = nil
		possibleExternalVars = append(possibleExternalVars, externalVars...)
		externalVars = nil
		if text != "" {
			possibleText = joinRetainedText(s.budget(), possibleText, text, false)
			text = ""
		}
	}
	key, unresolved, uncertain := s.resolvePrintedPath(name)
	seq := s.nextSeq()
	if uncertain {
		if !appendOnly {
			// A truncating write through an uncertain path
			// may replace any matching file, whether or not
			// the write itself is conditional, so earlier
			// contents demote to possible. An append removes
			// nothing and keeps them certain.
			s.markPossibleMatching(key, unresolved, true)
		}
		ukey := printedUncertainPrefix + key
		uncertainText := joinRetainedText(s.budget(), possibleText, text, false)
		rec := mergePrintedRecord(s.budget(), s.files[ukey], nil,
			append(possibleHosts, hosts...), nil, append(possibleVars, vars...),
			nil, append(possibleExternalVars, externalVars...), seq, "", uncertainText)
		rec.seq = seq
		rec.uncertain = true
		s.files[ukey] = rec
		return
	}
	switch {
	case appendOnly || conditional:
		if conditional && !appendOnly {
			// A conditional replacement may or may not run:
			// when it runs it replaces the earlier contents,
			// and when it does not the new contents never
			// land, so both are only possible. A conditional
			// append removes nothing, so earlier contents
			// stay certain there.
			s.markPossibleMatching(key, unresolved, uncertain)
		}
		rec := mergePrintedRecord(s.budget(), s.files[key], hosts, possibleHosts, vars, possibleVars,
			externalVars, possibleExternalVars, seq, text, possibleText)
		rec.seq = seq
		s.files[key] = rec
	default:
		rec := mergePrintedRecord(s.budget(), printedFileRecord{}, hosts, possibleHosts, vars, possibleVars,
			externalVars, possibleExternalVars, seq, text, possibleText)
		rec.seq = seq
		rec.truncSeq = seq
		s.files[key] = rec
	}
}

// invalidate drops a record a truncating write outside a print
// command replaced with contents the guard cannot read: : > urls.txt
// leaves the file empty, so its earlier destination is no longer
// evidence. A conditional truncation may not run, so the earlier
// contents demote to possible instead of staying certain: a
// read-only consumer must not credit a host the file may no longer
// name, while a mutating consumer still charges it. A truncation
// through an unresolved name may miss
// the recorded file, and one through a path a symlink could redirect
// may truncate a file in another directory, so both retain the
// earlier contents as possible contents instead of deleting them. A
// guaranteed exact truncation leaves an empty record carrying its
// truncSeq, so an earlier alias or uncertain write stays superseded
// for that exact consumer while still counting for a consumer in
// another directory the uncertain write may have landed in.
func (s *printedFileState) invalidate(name string, conditional bool) {
	key, unresolved, uncertain := s.resolvePrintedPath(name)
	if conditional {
		s.markPossibleMatching(key, unresolved, uncertain)
		return
	}
	if unresolved || uncertain {
		s.markPossibleMatching(key, unresolved, uncertain)
		return
	}
	seq := s.nextSeq()
	s.files[key] = printedFileRecord{seq: seq, truncSeq: seq}
}

// outputOverwrite records a named output file (curl -o, wget -O) an
// HTTP invocation writes its response to. The write is not a
// completed overwrite the guard can rely on: a failed request can
// leave the file unchanged, so the earlier contents stay as possible
// contents a mutating consumer still charges and a read-only consumer
// does not credit. A conditional invocation may not run at all,
// which leaves the same uncertainty.
func (s *printedFileState) outputOverwrite(name string) {
	key, unresolved, uncertain := s.resolvePrintedPath(name)
	s.markPossibleMatching(key, unresolved, uncertain)
}

// markPossibleMatching demotes the record keyed key, and every record
// that may alias it, to possible contents. An uncertain key may name
// a file in any directory, so it demotes every record with the same
// base name.
func (s *printedFileState) markPossibleMatching(key string, unresolved, uncertain bool) {
	for k, rec := range s.files {
		if k == key || printedMayMatch(key, unresolved, uncertain, k, rec) {
			s.files[k] = markPossibleRecord(s.budget(), rec, true)
		}
	}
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

// stdoutDest is where a statement's descriptor 1 ends up after its
// redirects are applied in order: a file (appending or truncating),
// the pipe or terminal it started on, or somewhere the guard cannot
// read (closed, duplicated from an inherited descriptor, or replaced
// by a read side).
type stdoutDest struct {
	file   string
	append bool
	pipe   bool
}

// lookupContents returns the recorded contents of name split the way
// a stdin source carries them: certain and possible hosts, variables
// this shell may still supply, and external variable dependencies
// captured at an earlier write.
func (s *printedFileState) lookupContents(name string) (hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, text, possibleText string) {
	for _, rec := range s.lookup(name) {
		hosts = appendUniqueStrings(hosts, rec.hosts...)
		possibleHosts = appendUniqueStrings(possibleHosts, rec.possibleHosts...)
		text = joinRetainedText(s.budget(), text, rec.text, false)
		possibleText = joinRetainedText(s.budget(), possibleText, rec.possibleText, false)
		for v, ref := range rec.vars {
			if ref.parentDepth >= 0 {
				externalVars = append(externalVars,
					printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
			} else {
				vars = append(vars, v)
			}
		}
		for v, ref := range rec.possibleVars {
			if ref.parentDepth >= 0 {
				possibleExternalVars = append(possibleExternalVars,
					printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
			} else {
				possibleVars = append(possibleVars, v)
			}
		}
	}
	return hosts, possibleHosts, vars, possibleVars, externalVars, possibleExternalVars, text, possibleText
}

// statementStdout resolves descriptor 1 through a statement's output
// redirects in shell order, following descriptor duplication: in
// echo text 3>req.cfg 1>&3 the print lands in req.cfg, and a later
// >other.cfg moves it again. truncated lists every file a truncating
// redirect opened, in order, including files descriptor 1 no longer
// points at: opening them emptied them even when the output went
// elsewhere.
func statementStdout(stmt *syntax.Stmt) (dest stdoutDest, truncated []string) {
	dests := map[string]stdoutDest{"1": {pipe: true}}
	if stmt == nil {
		return dests["1"], nil
	}
	fdOf := func(redir *syntax.Redirect) string {
		if redir.N != nil && redir.N.Value != "" {
			return redir.N.Value
		}
		switch redir.Op {
		case syntax.RdrIn, syntax.RdrInOut, syntax.Hdoc,
			syntax.DashHdoc, syntax.WordHdoc, syntax.DplIn:
			return "0"
		default:
			return "1"
		}
	}
	for _, redir := range stmt.Redirs {
		fd := fdOf(redir)
		switch redir.Op {
		case syntax.RdrOut, syntax.ClbOut:
			if name, ok := redirectFileName(redir); ok {
				dests[fd] = stdoutDest{file: name}
				truncated = append(truncated, name)
			} else {
				dests[fd] = stdoutDest{}
			}
		case syntax.AppOut:
			if name, ok := redirectFileName(redir); ok {
				dests[fd] = stdoutDest{file: name, append: true}
			} else {
				dests[fd] = stdoutDest{}
			}
		case syntax.RdrAll:
			if name, ok := redirectFileName(redir); ok {
				dests["1"] = stdoutDest{file: name}
				dests["2"] = stdoutDest{file: name}
				truncated = append(truncated, name)
			} else {
				dests["1"] = stdoutDest{}
				dests["2"] = stdoutDest{}
			}
		case syntax.AppAll:
			if name, ok := redirectFileName(redir); ok {
				dests["1"] = stdoutDest{file: name, append: true}
				dests["2"] = stdoutDest{file: name, append: true}
			} else {
				dests["1"] = stdoutDest{}
				dests["2"] = stdoutDest{}
			}
		case syntax.DplOut:
			target, ok := redirectFileName(redir)
			switch {
			case !ok || target == "-":
				dests[fd] = stdoutDest{}
			case isAllDigits(target):
				// 1>&3 copies wherever descriptor 3
				// points now; a descriptor the guard
				// has no destination for is inherited
				// and unreadable.
				dests[fd] = dests[target]
			case len(target) > 1 && target[len(target)-1] == '-' &&
				isAllDigits(target[:len(target)-1]):
				// 1>&3- moves descriptor 3 onto
				// descriptor 1 and closes descriptor 3,
				// so a later duplication from 3 reads a
				// closed descriptor, not the file.
				src := target[:len(target)-1]
				dests[fd] = dests[src]
				delete(dests, src)
			case redir.N == nil:
				// >&file sends both descriptors to
				// the file, like &>file.
				dests["1"] = stdoutDest{file: target}
				dests["2"] = stdoutDest{file: target}
				truncated = append(truncated, target)
			default:
				dests[fd] = stdoutDest{}
			}
		case syntax.DplIn:
			// 0<&3 copies descriptor 3 onto descriptor 0
			// and 0<&3- moves it, closing descriptor 3. The
			// destination is tracked so a later 1>&0 still
			// resolves through the copy, and 1<&3 likewise
			// copies wherever descriptor 3 points now.
			target, ok := redirectFileName(redir)
			switch {
			case !ok || target == "-":
				dests[fd] = stdoutDest{}
			case isAllDigits(target):
				dests[fd] = dests[target]
			case len(target) > 1 && target[len(target)-1] == '-' &&
				isAllDigits(target[:len(target)-1]):
				src := target[:len(target)-1]
				dests[fd] = dests[src]
				delete(dests, src)
			default:
				dests[fd] = stdoutDest{}
			}
		case syntax.RdrInOut:
			// <> reopens the descriptor read-write on the
			// named file without truncating it, replacing
			// wherever it pointed before: in echo text
			// 3>urls.txt 3<>other.txt 0<&3 1>&0 the print
			// lands in other.txt, and urls.txt stays the
			// empty file its truncation left. The write
			// overwrites from the start and leaves any
			// longer earlier contents in place past it, so
			// it merges like an append instead of replacing
			// the record.
			if name, ok := redirectFileName(redir); ok {
				dests[fd] = stdoutDest{file: name, append: true}
			} else {
				dests[fd] = stdoutDest{}
			}
		case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			// An input redirect reopens the descriptor on a
			// read side, replacing wherever it pointed
			// before, so a later duplication copies that
			// read side and not the stale destination: in
			// echo text 3>urls.txt 3<other.txt 0<&3 1>&0
			// the print goes to a read-only descriptor and
			// urls.txt stays empty.
			dests[fd] = stdoutDest{}
		}
	}
	return dests["1"], truncated
}

// teeOperands returns the files a tee invocation writes its stdin to,
// whether it appends, and whether the invocation is one tee accepts.
// Options are consumed in tee's own grammar, unambiguous long-option
// abbreviations included; an option tee does not have makes it exit
// before opening any file or copying stdin to stdout, so ok is false
// then and neither operands nor stdout carry the stdin contents. A
// lone - operand is retained: GNU tee writes a literal file named -
// in the working directory, while BusyBox and older GNU tee treat it
// as stdout, so the caller records its contents as possible, not
// certain.
func teeOperands(rest []callWord) (files []string, appendMode, ok bool) {
	endOpts := false
	for _, w := range rest {
		tok := commandWordText(w)
		switch {
		case endOpts:
			if tok != "" {
				files = append(files, tok)
			}
		case tok == "--":
			endOpts = true
		case strings.HasPrefix(tok, "--"):
			name, mode, hasEq := strings.Cut(tok[2:], "=")
			switch {
			case name != "" && strings.HasPrefix("append", name) && !hasEq:
				appendMode = true
			case name != "" && strings.HasPrefix("ignore-interrupts", name) && !hasEq:
			case name != "" && strings.HasPrefix("output-error", name):
				// GNU tee rejects a MODE it does not
				// accept before opening any output
				// file, so an invalid value is an
				// invocation tee does not accept. A
				// bare --output-error takes no value
				// and stays valid.
				if hasEq && !validTeeOutputErrorMode(mode) {
					return nil, false, false
				}
			default:
				// --help and --version exit without
				// copying, like an unknown option.
				return nil, false, false
			}
		case len(tok) > 1 && tok[0] == '-':
			for j := 1; j < len(tok); j++ {
				switch tok[j] {
				case 'a':
					appendMode = true
				case 'i', 'p':
				default:
					return nil, false, false
				}
			}
		case tok != "":
			files = append(files, tok)
		}
	}
	return files, appendMode, true
}

// validTeeOutputErrorMode reports whether mode is one of GNU tee's
// --output-error MODE names, exactly or as an unambiguous prefix.
// GNU tee resolves prefixes such as exit-n, so an exact-name check
// would reject a valid invocation, while an empty value and the
// ambiguous prefixes w and e match no single name and are rejected.
func validTeeOutputErrorMode(mode string) bool {
	if mode == "" {
		return false
	}
	matches := 0
	for _, name := range []string{"warn", "warn-nopipe", "exit", "exit-nopipe"} {
		if name == mode {
			return true
		}
		if strings.HasPrefix(name, mode) {
			matches++
		}
	}
	return matches == 1
}

// catOperands returns the files a cat invocation reads, with "-" for
// its stdin. ok is false when an option cat does not have makes it
// exit without reading anything.
func catOperands(rest []callWord) (files []string, ok bool) {
	endOpts := false
	for _, w := range rest {
		tok := commandWordText(w)
		switch {
		case endOpts:
			files = append(files, tok)
		case tok == "--":
			endOpts = true
		case strings.HasPrefix(tok, "--"):
			switch tok {
			case "--show-all", "--number-nonblank", "--show-ends",
				"--number", "--squeeze-blank", "--show-tabs",
				"--show-nonprinting":
			default:
				return nil, false
			}
		case len(tok) > 1 && tok[0] == '-':
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte("AbeEnsTuv", tok[j]) < 0 {
					return nil, false
				}
			}
		default:
			files = append(files, tok)
		}
	}
	return files, true
}

// copyCommandOperands returns the file operands of a cat, head or
// tail invocation, consuming each command's value-taking options
// first: in head -n 1 the 1 is the line count, not a file, so the
// invocation reads stdin exactly as head -n1 does. Long options
// take their value attached with = or as the next word, and GNU
// long-option abbreviations count. A -- ends option parsing, so a
// following -n is a filename. An option the command does not have
// is left in place as an operand-shaped word only where it cannot
// be told from one; the count that matters here is whether any
// file operand remains, and an unknown option makes the command
// exit without reading stdin, so it counts as an operand for that
// purpose.
func copyCommandOperands(prog string, rest []callWord) []string {
	if prog == "cat" {
		files, ok := catOperands(rest)
		if !ok {
			return []string{"\x00invalid"}
		}
		return files
	}
	var shortValue, shortFlags, longValue string
	var longNames []string
	switch prog {
	case "head":
		shortValue, shortFlags = "nc", "qvz"
		longValue = "lines bytes"
		longNames = []string{"lines", "bytes", "quiet", "silent", "verbose", "zero-terminated", "help", "version"}
	case "tail":
		shortValue, shortFlags = "ncs", "fFqvz"
		longValue = "lines bytes sleep-interval pid max-unchanged-stats"
		longNames = []string{"lines", "bytes", "sleep-interval", "pid", "max-unchanged-stats",
			"follow", "retry", "quiet", "silent", "verbose", "zero-terminated", "help", "version"}
	default:
		return nil
	}
	var files []string
	endOpts := false
	for i := 0; i < len(rest); i++ {
		tok := commandWordText(rest[i])
		switch {
		case endOpts:
			files = append(files, tok)
		case tok == "--":
			endOpts = true
		case strings.HasPrefix(tok, "--"):
			name, _, hasEq := strings.Cut(tok[2:], "=")
			matched := ""
			for _, long := range longNames {
				if long == name {
					matched = long
					break
				}
				if name != "" && strings.HasPrefix(long, name) {
					if matched != "" {
						matched = "\x00ambiguous"
						break
					}
					matched = long
				}
			}
			switch {
			case matched == "" || matched == "\x00ambiguous":
				files = append(files, tok)
			case !hasEq && strings.Contains(" "+longValue+" ", " "+matched+" "):
				// The next word is the option value,
				// never a filename.
				i++
			}
		case len(tok) > 1 && (tok[0] == '-' || (prog == "tail" && tok[0] == '+')):
			// Obsolete count forms (head -1, tail +2; the
			// plus form is tail only, head +2 names a file)
			// and flag bundles carry no separate
			// operand. A value-taking letter consumes
			// the rest of its bundle, or the next word
			// when it ends the bundle. A letter the
			// command does not have makes it exit
			// without reading anything.
			flags := tok[1:]
			for j := 0; j < len(flags); j++ {
				switch {
				case strings.IndexByte(shortValue, flags[j]) >= 0:
					if j+1 == len(flags) {
						i++
					}
					j = len(flags)
				case strings.IndexByte(shortFlags, flags[j]) >= 0 ||
					(flags[j] >= '0' && flags[j] <= '9'):
				default:
					files = append(files, tok)
					j = len(flags)
				}
			}
		default:
			files = append(files, tok)
		}
	}
	return files
}

// stdinSource resolves what a statement's stdin carries, applying
// redirects by file descriptor in order, as in the shell: only a
// redirect of descriptor 0 replaces stdin, so 3< /dev/null leaves a
// req.cfg on descriptor 0 in place, and 3<req.cfg <&3 duplicates the
// file onto stdin. A heredoc and a here-string carry their literal
// text and the variables it expands; an input redirect carries the
// printed record of the file it reads. present reports whether
// descriptor 0 was redirected at all, so a caller can fall back to
// inherited stdin only when it was not.
func (s *printedFileState) stdinSource(stmt *syntax.Stmt) (hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, present bool) {
	hosts, possibleHosts, vars, possibleVars, externalVars, possibleExternalVars, _, _, present =
		s.stdinSourceFull(stmt)
	return hosts, possibleHosts, vars, possibleVars, externalVars, possibleExternalVars, present
}

func (s *printedFileState) stdinSourceFull(stmt *syntax.Stmt) (hosts, possibleHosts, vars, possibleVars []string, externalVars, possibleExternalVars []printedVarUse, text, possibleText string, present bool) {
	if stmt == nil {
		return nil, nil, nil, nil, nil, nil, "", "", false
	}
	type fdSource struct {
		hosts, possibleHosts, vars, possibleVars []string
		externalVars, possibleExternalVars       []printedVarUse
		text, possibleText                       string
		present                                  bool
		// inherited marks a descriptor still pointing at the
		// stdin the statement inherited, through copies and
		// moves: 3<&0 </dev/null <&3 leaves descriptor 0 on
		// the pipe, so the caller falls back to the pipeline
		// or inherited contents instead of the replacement.
		inherited bool
	}
	sources := map[string]fdSource{"0": {inherited: true}}
	fdOf := func(redir *syntax.Redirect, def string) string {
		if redir.N != nil && redir.N.Value != "" {
			return redir.N.Value
		}
		return def
	}
	for _, redir := range stmt.Redirs {
		switch redir.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			if redir.Hdoc == nil {
				continue
			}
			src := fdSource{vars: collectParamRefs(redir.Hdoc), present: true,
				text: renderWordShallow(redir.Hdoc)}
			extractHostsFromText(src.text, func(h string) { src.hosts = append(src.hosts, h) })
			sources[fdOf(redir, "0")] = src
		case syntax.WordHdoc:
			if redir.Word == nil {
				continue
			}
			// A here-string feeds the decoded word, not its
			// quoted spelling: sh <<<'curl ...' runs the
			// curl command, so the retained text is the
			// literal contents with the outer quotes
			// removed, exactly as a heredoc body arrives.
			src := fdSource{vars: collectParamRefs(redir.Word), present: true,
				text: renderWordUnquotedShallow(redir.Word)}
			extractHostsFromText(src.text, func(h string) { src.hosts = append(src.hosts, h) })
			sources[fdOf(redir, "0")] = src
		case syntax.RdrIn, syntax.RdrInOut:
			name, ok := redirectFileName(redir)
			if !ok {
				continue
			}
			if isStdinAlias(name) {
				// Opening a stdin device path
				// duplicates whatever descriptor 0
				// points at when the redirect runs.
				sources[fdOf(redir, "0")] = sources["0"]
				continue
			}
			src := fdSource{present: true}
			for _, rec := range s.lookup(name) {
				src.hosts = appendUniqueStrings(src.hosts, rec.hosts...)
				src.possibleHosts = appendUniqueStrings(src.possibleHosts, rec.possibleHosts...)
				src.text = joinRetainedText(s.budget(), src.text, rec.text, false)
				src.possibleText = joinRetainedText(s.budget(), src.possibleText, rec.possibleText, false)
				for v, ref := range rec.vars {
					if ref.parentDepth >= 0 {
						src.externalVars = append(src.externalVars,
							printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
					} else {
						src.vars = append(src.vars, v)
					}
				}
				for v, ref := range rec.possibleVars {
					if ref.parentDepth >= 0 {
						src.possibleExternalVars = append(src.possibleExternalVars,
							printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
					} else {
						src.possibleVars = append(src.possibleVars, v)
					}
				}
			}
			sources[fdOf(redir, "0")] = src
		case syntax.DplIn, syntax.DplOut:
			// <&3 duplicates descriptor 3 onto the target
			// descriptor (stdin by default), <&3- moves it,
			// and <&- closes it. A target the guard has no
			// source for is an inherited descriptor whose
			// contents it cannot read, so stdin is present
			// but names no host. Duplication travels in
			// both directions, so 3>&0 saves the pipe on
			// descriptor 3 the same way 3<&0 does.
			def := "0"
			if redir.Op == syntax.DplOut {
				def = "1"
			}
			target, ok := redirectFileName(redir)
			if !ok {
				continue
			}
			if redir.Op == syntax.DplOut && redir.N == nil &&
				!isAllDigits(target) && target != "-" &&
				!(len(target) > 1 && target[len(target)-1] == '-' &&
					isAllDigits(target[:len(target)-1])) {
				// >&file, with a file target and no left
				// descriptor, sends both output
				// descriptors to the file. A numeric
				// target is duplication instead: >&0
				// means 1>&0, and >&3- moves descriptor
				// 3, so those fall through to the
				// duplication below and keep the saved
				// source a later <&1 restores.
				sources["1"] = fdSource{present: true}
				sources["2"] = fdSource{present: true}
				continue
			}
			src := fdSource{present: true}
			switch {
			case isAllDigits(target):
				if dup, ok := sources[target]; ok {
					src = dup
				}
			case len(target) > 1 && target[len(target)-1] == '-' &&
				isAllDigits(target[:len(target)-1]):
				moved := target[:len(target)-1]
				if dup, ok := sources[moved]; ok {
					src = dup
				}
				sources[moved] = fdSource{present: true}
			}
			sources[fdOf(redir, def)] = src
		case syntax.RdrOut, syntax.AppOut, syntax.ClbOut:
			// An output redirect replaces its descriptor
			// with a write side, descriptor 0 included
			// (0>file), and a later duplication copies
			// that write side, not the stale source.
			sources[fdOf(redir, "1")] = fdSource{present: true}
		case syntax.RdrAll, syntax.AppAll:
			sources["1"] = fdSource{present: true}
			sources["2"] = fdSource{present: true}
		}
	}
	src := sources["0"]
	if src.inherited {
		return nil, nil, nil, nil, nil, nil, "", "", false
	}
	return src.hosts, src.possibleHosts, src.vars, src.possibleVars,
		src.externalVars, src.possibleExternalVars, src.text, src.possibleText, src.present
}

// outputFileNames returns the files an HTTP invocation writes its
// response to (curl -o/--output, wget -O/--output-document), in the
// same bundled and abbreviated option grammar. Every option is
// consumed by the selected client's own arity table, including
// options that name no output file, so a header operand that spells
// -oreq.cfg is a header value, not an output option, and wget's -c
// flag does not stop the scan before a bundled -O the way curl's
// operand-taking -c ends its bundle. The caller records a named
// output file as a possible overwrite after the invocation has read
// its own inputs.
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
	var opts commandOptionSet
	switch strings.ToLower(wrapperProgramBase(prog)) {
	case "curl", "curlie":
		short, long, longMin, opts = 'o', "output", 3, curlOptions
	case "wget", "wget2":
		short, long, longMin, opts = 'O', "output-document", 7, wgetOptions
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
			switch {
			case optName == long || abbreviatedOption(optName, long, longMin):
				if eq {
					out = append(out, optVal)
				} else if i+1 < len(toks) {
					out = append(out, toks[i+1])
					i++
				}
			case !eq && longOptionTakesValue(opts, optName):
				// A non-output option operand is consumed,
				// even when it spells an output option.
				i++
			}
			continue
		}
		if len(tok) < 2 || tok[0] != '-' {
			continue
		}
		for j := 1; j < len(tok); j++ {
			ch := tok[j]
			if ch == short {
				if j+1 < len(tok) {
					out = append(out, tok[j+1:])
				} else if i+1 < len(toks) {
					out = append(out, toks[i+1])
					i++
				}
				break
			}
			// A value-taking option ends the bundle: in
			// curl -Ko the o is the config filename, and
			// in curl -H -oreq.cfg the next word is the
			// header operand. The table is the client's
			// own, so wget -cO still reaches the O.
			if opts.shortArgs[ch] || opts.shortData[ch] {
				if j == len(tok)-1 {
					i++
				}
				break
			}
			if !opts.shortFlags[ch] {
				break
			}
		}
	}
	return out
}

// consumeReadingInputs charges the printed destinations one actual
// HTTP invocation reads: the files its options name, looked up in
// its own filesystem context, and its stdin when an option reads
// stdin. Possible contents count only for a mutating invocation: a
// read-only one does not credit a host the file may no longer name
// as baseline evidence. A program that sends no request never
// reaches here, so option-shaped printed text (echo -K req.cfg)
// charges nothing, and a remote invocation looks in the remote map
// its caller gave it, never in the local one.
func consumeReadingInputs(ctx shellClassifyContext, prog string, rest []callWord, mutating bool) (hosts []string, vars []string, externalVars []printedVarUse) {
	if !httpClientProgs[strings.ToLower(wrapperProgramBase(prog))] {
		return nil, nil, nil
	}
	files, stdin := consumedRequestInputs(prog, rest)
	if stdin {
		if !stdinBodyOnlyWithDestination(prog, rest) {
			hosts = append(hosts, ctx.stdinHosts...)
			vars = append(vars, ctx.stdinVars...)
			externalVars = append(externalVars, ctx.stdinExternalVars...)
			if mutating {
				hosts = append(hosts, ctx.stdinPossibleHosts...)
				vars = append(vars, ctx.stdinPossibleVars...)
				externalVars = append(externalVars, ctx.stdinPossibleExternalVars...)
			}
		}
		if ctx.stdinConsumed != nil {
			*ctx.stdinConsumed = true
		}
	}
	if ctx.files == nil {
		return hosts, vars, externalVars
	}
	for _, file := range files {
		for _, rec := range ctx.files.lookup(file) {
			hosts = append(hosts, rec.hosts...)
			for v, ref := range rec.vars {
				if ref.parentDepth >= 0 {
					externalVars = append(externalVars,
						printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
				} else {
					vars = append(vars, v)
				}
			}
			if mutating {
				hosts = append(hosts, rec.possibleHosts...)
				for v, ref := range rec.possibleVars {
					if ref.parentDepth >= 0 {
						externalVars = append(externalVars,
							printedVarUse{name: v, parentDepth: ref.parentDepth, resolved: ref.resolved})
					} else {
						vars = append(vars, v)
					}
				}
			}
		}
	}
	return hosts, vars, externalVars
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
		if v == "-" || isStdinAlias(v) {
			// A stdin device path opens descriptor 0
			// itself, so curl -K /dev/stdin reads the
			// pipeline contents, not a named file.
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
