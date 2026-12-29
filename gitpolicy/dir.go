package gitpolicy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// FindGitDir locates the .git directory a git invocation would use.
// It understands chained global -C, --git-dir and GIT_DIR, and otherwise walks
// parents from the resulting directory, recognizing both .git entries and bare
// repositories. Subcommand options such as `git commit -C <hash>` are ignored.
// An empty path and a nil error means no repository is visible yet. A symlink
// anywhere on the path is an error.
func FindGitDir(cwd string, args []string, environ []string) (string, error) {
	base, err := discoveryBase(cwd, args)
	if err != nil {
		return "", err
	}
	fromCmd := ""
	limit := commandIndex(args)
	if limit > len(args) {
		limit = len(args)
	}
	for i := 0; i < limit; i++ {
		a := args[i]
		switch {
		case a == "--git-dir" && i+1 < limit:
			fromCmd = args[i+1]
			i++
		case strings.HasPrefix(a, "--git-dir="):
			fromCmd = strings.TrimPrefix(a, "--git-dir=")
		}
	}
	if fromCmd != "" {
		p, err := joinNoFollowFile(base, fromCmd)
		if err != nil {
			return "", err
		}
		return resolveGit(p)
	}
	if v := environValue(environ, "GIT_DIR"); v != "" {
		p, err := joinNoFollowFile(base, v)
		if err != nil {
			return "", err
		}
		return resolveGit(p)
	}
	if operand := gitServiceOperand(args); operand != "" {
		return serviceOperandDir(base, operand)
	}
	dir := base
	for {
		g, err := resolveGit(filepath.Join(dir, ".git"))
		if err != nil || g != "" {
			return g, err
		}
		bare, err := isBareGitDir(dir)
		if err != nil {
			return "", err
		}
		if bare {
			return filepath.Clean(dir), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", nil
}

// discoveryBase is the directory Git works from after its global -C chain, with
// every component resolved without following symlinks.
func discoveryBase(cwd string, args []string) (string, error) {
	base, err := resolveNoFollow(cwd)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		base = filepath.Clean(cwd)
	}
	limit := commandIndex(args)
	if limit > len(args) {
		limit = len(args)
	}
	for i := 0; i < limit; i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < limit:
			base, err = joinNoFollow(base, args[i+1])
			if err != nil {
				return "", err
			}
			i++
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			base, err = joinNoFollow(base, a[2:])
			if err != nil {
				return "", err
			}
		}
	}
	return base, nil
}

// gitServiceOperand returns the repository operand of the three Git service
// subcommands that open a caller-named directory. Their options precede the
// operand, so the last non-option is the path Git will use.
func gitServiceOperand(args []string) string {
	command := commandIndex(args)
	if command >= len(args) {
		return ""
	}
	switch args[command] {
	case "upload-pack", "receive-pack", "upload-archive":
	default:
		return ""
	}
	operand := ""
	options := true
	for _, arg := range args[command+1:] {
		if options {
			if arg == "--" {
				options = false
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
		}
		operand = arg
	}
	return operand
}

// serviceOperandDir resolves the repository a service subcommand is handed
// positionally: the operand as named, then Git's ".git" suffix fallback.
func serviceOperandDir(base, operand string) (string, error) {
	primary, err := joinNoFollow(base, operand)
	if err != nil {
		return "", err
	}
	if g, err := resolveGit(filepath.Join(primary, ".git")); err != nil || g != "" {
		return g, err
	}
	if bare, err := isBareGitDir(primary); err != nil || bare {
		return filepath.Clean(primary), err
	}
	suffixed, err := joinNoFollow(base, operand+".git")
	if err != nil {
		return "", err
	}
	if g, err := resolveGit(filepath.Join(suffixed, ".git")); err != nil || g != "" {
		return g, err
	}
	if bare, err := isBareGitDir(suffixed); err != nil || bare {
		return filepath.Clean(suffixed), err
	}
	return "", nil
}

// DiscoverGitDirs lists every repository one git invocation can reach, most
// likely first. FindGitDir resolves the repository the selector points at;
// upload-pack, receive-pack and upload-archive also accept a repository as a
// positional operand, and which of the two Git opens depends on the
// subcommand, on whether the paths are local, and on the version. Guessing
// would leave the other repository's configuration live, so the wrapper
// neutralizes both. The result holds at most two entries.
func DiscoverGitDirs(cwd string, args []string, environ []string) ([]string, error) {
	primary, err := FindGitDir(cwd, args, environ)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, 2)
	if primary != "" {
		out = append(out, primary)
	}
	if operand := gitServiceOperand(args); operand != "" {
		base, err := discoveryBase(cwd, args)
		if err != nil {
			return nil, err
		}
		extra, err := serviceOperandDir(base, operand)
		if err != nil {
			return nil, err
		}
		if extra != "" && !containsDir(out, extra) {
			out = append(out, extra)
		}
	}
	return out, nil
}

func environValue(environ []string, key string) string {
	pfx := key + "="
	for i := len(environ) - 1; i >= 0; i-- {
		if strings.HasPrefix(environ[i], pfx) {
			return environ[i][len(pfx):]
		}
	}
	return ""
}

func joinAbs(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

func rawJoin(base, p string) string {
	p = filepath.FromSlash(p)
	if filepath.IsAbs(p) {
		return p
	}
	base = filepath.FromSlash(base)
	return strings.TrimRight(base, `/\`) + string(filepath.Separator) + strings.TrimLeft(p, `/\`)
}

func rawPathParts(path string) (string, []string) {
	path = filepath.FromSlash(path)
	volume := filepath.VolumeName(path)
	root := volume
	rest := strings.TrimPrefix(path, volume)
	if strings.HasPrefix(rest, string(filepath.Separator)) {
		root += string(filepath.Separator)
		rest = strings.TrimPrefix(rest, string(filepath.Separator))
	} else if volume == "" && strings.HasPrefix(path, string(filepath.Separator)) {
		root = string(filepath.Separator)
		rest = strings.TrimPrefix(path, string(filepath.Separator))
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == rune(filepath.Separator) || (os.PathSeparator == '\\' && r == '/')
	})
	return root, parts
}

func rawSplitLast(path string) (parent, name string) {
	path = filepath.FromSlash(path)
	last := strings.LastIndexAny(path, string(filepath.Separator)+"/")
	if last < 0 {
		return "", path
	}
	name = path[last+1:]
	parent = path[:last]
	if parent == "" {
		parent = string(filepath.Separator)
	} else if strings.HasSuffix(parent, ":") {
		parent += string(filepath.Separator)
	}
	return parent, name
}

func joinNoFollow(base, p string) (string, error) {
	joined := rawJoin(base, p)
	out, err := resolveNoFollowJoin(base, p)
	if err != nil {
		if os.IsNotExist(err) {
			return filepath.Clean(joined), nil
		}
		return "", err
	}
	return out, nil
}

// joinNoFollowFile resolves the parent of p without following symlinks and
// allows the final component to be a regular file. An explicit --git-dir or
// GIT_DIR may name a linked worktree's .git file, which is not a directory.
func joinNoFollowFile(base, p string) (string, error) {
	joined := rawJoin(base, p)
	parent, name := rawSplitLast(joined)
	if name == "" {
		return joinNoFollow(base, p)
	}
	out, err := resolveNoFollow(parent)
	if err != nil {
		if os.IsNotExist(err) {
			return filepath.Clean(joined), nil
		}
		return "", err
	}
	final := filepath.Join(out, name)
	if err := refuseSymlinkPath(final); err != nil {
		if os.IsNotExist(err) {
			return filepath.Clean(joined), nil
		}
		return "", err
	}
	return final, nil
}

// isBareGitDir reports whether dir itself is a git directory (a bare
// repository), using the metadata git requires: a valid HEAD file, an objects
// directory, and a refs or reftable directory. Unrelated directories do not
// match. Symlinks are refused like everywhere else in discovery.
func isBareGitDir(dir string) (bool, error) {
	if err := refuseSymlinkPath(dir); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	head := filepath.Join(dir, "HEAD")
	if err := refuseSymlinkPath(head); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	hfi, err := os.Lstat(head)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if hfi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrSymlink, head)
	}
	if !hfi.Mode().IsRegular() {
		return false, nil
	}
	ok, err := validHeadFile(head)
	if err != nil || !ok {
		return false, err
	}
	ok, err = isRealDir(filepath.Join(dir, "objects"))
	if err != nil || !ok {
		return false, err
	}
	for _, name := range []string{"refs", "reftable"} {
		ok, err := isRealDir(filepath.Join(dir, name))
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func validHeadFile(path string) (bool, error) {
	data, err := readFileBounded(path, 4096)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	t := strings.TrimSpace(string(data))
	if rest, ok := strings.CutPrefix(t, "ref:"); ok {
		return strings.HasPrefix(strings.TrimSpace(rest), "refs/"), nil
	}
	if len(t) != 40 && len(t) != 64 {
		return false, nil
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false, nil
		}
	}
	return true, nil
}

func isRealDir(path string) (bool, error) {
	if err := refuseSymlinkPath(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	return fi.IsDir(), nil
}

// resolveGit accepts a .git directory or a .git file that points at the real
// git dir (a worktree or submodule). A symlink is refused.
func resolveGit(path string) (string, error) {
	if err := refuseSymlinkPath(path); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if fi.IsDir() {
		return filepath.Clean(path), nil
	}
	if !fi.Mode().IsRegular() {
		return "", nil
	}
	b, err := readFileBounded(path, 4096)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	const pfx = "gitdir:"
	if !strings.HasPrefix(strings.ToLower(line), pfx) {
		return "", nil
	}
	target := strings.TrimSpace(line[len(pfx):])
	if target == "" {
		return "", nil
	}
	joined, err := joinNoFollow(filepath.Dir(path), target)
	if err != nil {
		return "", err
	}
	if err := refuseSymlinkPath(joined); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	tfi, err := os.Lstat(joined)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if tfi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", ErrSymlink, joined)
	}
	if !tfi.IsDir() {
		return "", nil
	}
	return filepath.Clean(joined), nil
}

// readFileBounded reads at most limit bytes and reports an error when the file
// is larger, so an oversized gitfile cannot force an unbounded allocation.
func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("gitpolicy: %s is larger than %d bytes", path, limit)
	}
	return b, nil
}

// NeutralizeDir rewrites gitDir/config and disables non-sample hooks, then the
// same for commondir, config.worktree, .git/modules and .git/worktrees.
func NeutralizeDir(gitDir string) (removed []string, hooks bool, err error) {
	return neutralizeDirSeen(gitDir, map[string]bool{}, "", false)
}

// A nonempty workspace scopes host writes. Preflight walks the same common
// and nested metadata without modifying config or hooks.
func neutralizeDirSeen(gitDir string, seen map[string]bool, workspace string, preflight bool) (removed []string, hooks bool, err error) {
	gitDir = filepath.Clean(gitDir)
	if workspace != "" && !workspaceContains(workspace, gitDir) {
		return nil, false, errOutsideWorkspace
	}
	if seen[gitDir] {
		return nil, false, nil
	}
	seen[gitDir] = true
	if err := refuseSymlinkPath(gitDir); err != nil {
		return nil, false, err
	}
	fi, err := os.Lstat(gitDir)
	if err != nil {
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%w: %s", ErrSymlink, gitDir)
	}
	if !fi.IsDir() {
		return nil, false, fmt.Errorf("gitpolicy: %s is not a directory", gitDir)
	}

	if workspace != "" {
		// Linked worktrees may also share config with a checkout outside the
		// workspace. Check the backpointer before modifying their metadata.
		linked, err := readNoFollow(gitDir, "gitdir")
		if err != nil && !os.IsNotExist(err) {
			return nil, false, err
		}
		if target := strings.TrimSpace(string(linked)); target != "" {
			path, err := joinNoFollowFile(gitDir, target)
			if err != nil {
				return nil, false, err
			}
			if !workspaceContains(workspace, path) {
				return nil, false, errOutsideWorkspace
			}
		}
	}
	if !preflight {
		cfg, err := readNoFollow(gitDir, "config")
		if err != nil && !os.IsNotExist(err) {
			return nil, false, err
		}
		if len(cfg) > 0 {
			out, drop := NeutralizeConfig(string(cfg))
			if len(drop) > 0 {
				if err := writeNoFollow(gitDir, "config", []byte(out)); err != nil {
					return nil, false, err
				}
				removed = append(removed, drop...)
			}
		}
		h, err := disableHooks(gitDir)
		if err != nil {
			return removed, h, err
		}
		hooks = h

		// extensions.worktreeConfig often lives in the common config, not in this
		// directory. Strip config.worktree whenever the file is there.
		r, err := neutralizeNamedConfig(gitDir, "config.worktree")
		if err != nil {
			return removed, hooks, err
		}
		removed = append(removed, r...)
	}

	common, err := readCommondir(gitDir)
	if err != nil {
		return removed, hooks, err
	}
	if common != "" {
		r, h, err := neutralizeDirSeen(common, seen, workspace, preflight)
		removed = append(removed, r...)
		hooks = hooks || h
		if err != nil {
			return removed, hooks, err
		}
	}

	r, h, err := neutralizeNested(gitDir, "modules", seen, workspace, preflight)
	removed = append(removed, r...)
	hooks = hooks || h
	if err != nil {
		return removed, hooks, err
	}

	r, h, err = neutralizeNested(gitDir, "worktrees", seen, workspace, preflight)
	removed = append(removed, r...)
	hooks = hooks || h
	if err != nil {
		return removed, hooks, err
	}
	return removed, hooks, nil
}

func neutralizeNamedConfig(dir, name string) ([]string, error) {
	data, err := readNoFollow(dir, name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out, removed := NeutralizeConfig(string(data))
	if len(removed) == 0 {
		return nil, nil
	}
	if err := writeNoFollow(dir, name, []byte(out)); err != nil {
		return nil, err
	}
	return removed, nil
}

func readCommondir(gitDir string) (string, error) {
	data, err := readNoFollow(gitDir, "commondir")
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	target := strings.TrimSpace(string(data))
	if target == "" {
		return "", nil
	}
	joined, err := joinNoFollow(gitDir, target)
	if err != nil {
		return "", err
	}
	return joined, nil
}

func neutralizeNested(gitDir, name string, seen map[string]bool, workspace string, preflight bool) (removed []string, hooks bool, err error) {
	root := filepath.Join(gitDir, name)
	fi, err := os.Lstat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%w: %s", ErrSymlink, root)
	}
	if !fi.IsDir() {
		return nil, false, nil
	}
	err = walkNoFollowDirs(root, func(dir string) error {
		if !hasGitMeta(dir) {
			return nil
		}
		r, h, nerr := neutralizeDirSeen(dir, seen, workspace, preflight)
		removed = append(removed, r...)
		hooks = hooks || h
		return nerr
	})
	return removed, hooks, err
}

func hasGitMeta(dir string) bool {
	for _, name := range []string{"config", "config.worktree", "commondir"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// NeutralizeHost uses the original workdir as the writable workspace.
func NeutralizeHost(workdir, command string, environ []string) ([]string, bool, error) {
	return NeutralizeHostDirs(workdir, []string{workdir}, command, environ)
}

// NeutralizeHostDirs shares the directory limit and repository checks across
// all possible starting points, keeping the original workspace fixed. An empty
// workspace prevents repository mutation, as for a custom tool preview.
func NeutralizeHostDirs(workspace string, starts []string, command string, environ []string) ([]string, bool, error) {
	return neutralizeHostRepos(workspace, environ, func(add func(string, []string, []string)) error {
		for _, dir := range starts {
			add(dir, nil, nil)
		}
		_, err := walkBashGit(starts, command, add)
		return err
	})
}

var errOutsideWorkspace = errors.New("gitpolicy: repository metadata is outside the task workspace")

func workspaceContains(workspace, path string) bool {
	if workspace == "" {
		return false
	}
	rel, err := filepath.Rel(workspace, path)
	return err == nil && filepath.IsLocal(rel)
}

// neutralizeHostRepos discovers and validates all metadata before the first
// config/hook mutation. Incidental discovery of an external repository must
// not alter host files; an explicit Git operation on that repo is refused.
func neutralizeHostRepos(workspace string, environ []string, discover func(func(string, []string, []string)) error) (removed []string, hooks bool, err error) {
	if workspace != "" {
		workspace, err = resolveNoFollow(workspace)
		if err != nil {
			return nil, false, err
		}
		workspace, err = filepath.Abs(workspace)
		if err != nil {
			return nil, false, err
		}
	}
	var repos []string
	required := map[string]bool{}
	add := func(dir string, args []string, extraEnv []string) {
		if err != nil {
			return
		}
		explicit := args != nil
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v" || args[0] == "version") {
			return // Git version output does not read repository config.
		}
		if workspace == "" {
			if explicit {
				err = errOutsideWorkspace
			}
			return
		}
		dir, err = filepath.Abs(dir)
		if err != nil {
			return
		}
		env := environ
		if len(extraEnv) > 0 {
			env = append(append([]string{}, environ...), extraEnv...)
		}
		if explicit && environValue(env, "GIT_COMMON_DIR") != "" {
			err = errOutsideWorkspace
			return
		}
		var dirs []string
		dirs, err = DiscoverGitDirs(dir, args, env)
		if err != nil {
			return
		}
		for _, g := range dirs {
			if !workspaceContains(workspace, g) {
				if explicit {
					err = errOutsideWorkspace
				}
				continue
			}
			if _, known := required[g]; !known {
				repos = append(repos, g)
			}
			required[g] = required[g] || explicit
		}
	}
	if discoverErr := discover(add); discoverErr != nil {
		return nil, false, discoverErr
	}
	if err != nil {
		return nil, false, err
	}

	// Preflight each full graph independently, so a non-Git command can leave
	// a linked repository alone rather than modify part of its metadata.
	var writable []string
	for _, repo := range repos {
		_, _, err := neutralizeDirSeen(repo, map[string]bool{}, workspace, true)
		if errors.Is(err, errOutsideWorkspace) && !required[repo] {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		writable = append(writable, repo)
	}
	seen := map[string]bool{}
	for _, repo := range writable {
		r, h, err := neutralizeDirSeen(repo, seen, workspace, false)
		removed = append(removed, r...)
		hooks = hooks || h
		if err != nil {
			return removed, hooks, err
		}
	}
	return removed, hooks, nil
}

// CommandCwd is the directory a later command in the same shell definitely
// uses after command, or "" when the result depends on runtime control flow,
// a non-literal cd, or a parse failure.
func CommandCwd(start, command string) string {
	definite, _ := CommandCwds([]string{start}, command)
	return definite
}

// CommandCwds returns every directory a shell could be in after command when
// it may start in any of starts. A cd in a conditional, loop or case branch
// adds candidates without dropping the paths that skip it, so callers can
// neutralize each candidate before a later git invocation instead of trusting
// a single predicted directory. definite is the one directory every execution
// path ends in, or "" when the outcome is uncertain. An overflow returns no
// candidates. NeutralizeHostDirs refuses the command in that case.
func CommandCwds(starts []string, command string) (definite string, candidates []string) {
	out, err := walkBashGit(starts, command, func(string, []string, []string) {})
	if err != nil {
		return "", nil
	}
	if out.exact && len(out.dirs) == 1 {
		definite = out.dirs[0]
	}
	return definite, out.dirs
}

type pyDirOp struct {
	at    int
	path  string
	chdir bool
	shell string
	args  []string
}

type pyTokenKind uint8

const (
	pyIdent pyTokenKind = iota
	pyString
	pyPunct
)

type pyToken struct {
	kind    pyTokenKind
	text    string
	literal bool
	at      int
}

// pythonDirOps returns the supported literal directory operations in source
// order. Applying chdir cumulatively before the next git -C matches the
// process the script runs.
func pythonDirOps(code string) []pyDirOp {
	tokens := pyLex(code)
	depths := pyDepths(tokens)
	commands := make(map[string]string)
	argvs := make(map[string][]string)
	var ops []pyDirOp
	for i, token := range tokens {
		if token.kind == pyIdent && depths[i] == 0 && (i == 0 || tokens[i-1].text != ".") &&
			i+2 < len(tokens) && tokens[i+1].text == "=" {
			delete(commands, token.text)
			delete(argvs, token.text)
			if tokens[i+2].kind == pyString && tokens[i+2].literal {
				commands[token.text] = tokens[i+2].text
			} else if argv, ok := pyStringListAt(tokens, i+2); ok {
				argvs[token.text] = argv
			}
		}
		if token.kind != pyIdent {
			continue
		}
		if token.text == "os" && (i == 0 || tokens[i-1].text != ".") &&
			i+3 < len(tokens) &&
			tokens[i+1].text == "." && tokens[i+2].kind == pyIdent && tokens[i+2].text == "chdir" &&
			tokens[i+3].text == "(" {
			if close, ok := pyClosing(tokens, i+3); ok {
				args := pySplitExpr(tokens, i+4, close)
				if len(args) > 0 {
					arg := args[0]
					if len(arg) >= 2 && arg[0].kind == pyIdent && arg[0].text == "path" && arg[1].text == "=" {
						arg = arg[2:]
					}
					if path, ok := pyJoinedStrings(arg); ok && path != "" {
						ops = append(ops, pyDirOp{at: token.at, path: path, chdir: true})
					} else if len(arg) == 1 && arg[0].kind == pyIdent {
						// path = "repo"; os.chdir(path) - the binding was
						// recorded as a literal, so the target is known.
						if path := commands[arg[0].text]; path != "" {
							ops = append(ops, pyDirOp{at: token.at, path: path, chdir: true})
						}
					}
				}
			}
		}
		if i+1 >= len(tokens) || tokens[i+1].text != "(" {
			continue
		}
		name, _, ok := pyDottedCall(tokens, i)
		if !ok || !pyExecCall(name) {
			continue
		}
		close, ok := pyClosing(tokens, i+1)
		if !ok {
			continue
		}
		for _, arg := range pySplitExpr(tokens, i+2, close) {
			pyAppendArgOps(&ops, arg, token.at, commands, argvs)
		}
	}
	sort.SliceStable(ops, func(i, j int) bool { return ops[i].at < ops[j].at })
	return ops
}

func pyLex(code string) []pyToken {
	var out []pyToken
	for i := 0; i < len(code); {
		c := code[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' {
			i++
			continue
		}
		if c == '#' {
			for i < len(code) && code[i] != '\n' && code[i] != '\r' {
				i++
			}
			continue
		}
		if c == '\'' || c == '"' {
			if token, next, ok := pyStringToken(code, i, i, ""); ok {
				out = append(out, token)
				i = next
				continue
			}
			i++
			continue
		}
		if pyIdentStart(c) {
			start := i
			i++
			for i < len(code) && pyIdentContinue(code[i]) {
				i++
			}
			word := code[start:i]
			if i < len(code) && (code[i] == '\'' || code[i] == '"') && pyStringPrefix(word) {
				if token, next, ok := pyStringToken(code, start, i, word); ok {
					out = append(out, token)
					i = next
					continue
				}
			}
			out = append(out, pyToken{kind: pyIdent, text: word, at: start})
			continue
		}
		out = append(out, pyToken{kind: pyPunct, text: code[i : i+1], at: i})
		i++
	}
	return out
}

func pyIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func pyIdentContinue(c byte) bool {
	return pyIdentStart(c) || c >= '0' && c <= '9'
}

func pyStringPrefix(s string) bool {
	if len(s) < 1 || len(s) > 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
		default:
			return false
		}
	}
	return true
}

func pyStringToken(code string, start, quoteAt int, prefix string) (pyToken, int, bool) {
	quote := code[quoteAt]
	width := 1
	if quoteAt+2 < len(code) && code[quoteAt+1] == quote && code[quoteAt+2] == quote {
		width = 3
	}
	delim := strings.Repeat(string(quote), width)
	contentStart := quoteAt + width
	for i := contentStart; i < len(code); {
		if code[i] == '\\' {
			if i+1 >= len(code) {
				return pyToken{}, 0, false
			}
			i += 2
			continue
		}
		if width == 3 {
			if strings.HasPrefix(code[i:], delim) {
				value, ok := pyDecodeString(code[contentStart:i], prefix)
				if !ok {
					return pyToken{kind: pyString, at: start}, i + width, true
				}
				return pyToken{kind: pyString, text: value, literal: true, at: start}, i + width, true
			}
			i++
			continue
		}
		if code[i] == quote {
			value, ok := pyDecodeString(code[contentStart:i], prefix)
			if !ok {
				return pyToken{kind: pyString, at: start}, i + 1, true
			}
			return pyToken{kind: pyString, text: value, literal: true, at: start}, i + 1, true
		}
		if code[i] == '\n' || code[i] == '\r' {
			return pyToken{}, 0, false
		}
		i++
	}
	return pyToken{}, 0, false
}

func pyDecodeString(content, prefix string) (string, bool) {
	lower := strings.ToLower(prefix)
	if strings.ContainsAny(lower, "fb") {
		return "", false
	}
	if strings.Contains(lower, "r") {
		return content, true
	}
	var out strings.Builder
	for i := 0; i < len(content); i++ {
		if content[i] != '\\' {
			out.WriteByte(content[i])
			continue
		}
		if i+1 >= len(content) {
			return "", false
		}
		i++
		switch content[i] {
		case '\\', '\'', '"':
			out.WriteByte(content[i])
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'a':
			out.WriteByte('\a')
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'v':
			out.WriteByte('\v')
		case '\n':
		case '\r':
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			}
		default:
			out.WriteByte('\\')
			out.WriteByte(content[i])
		}
	}
	return out.String(), true
}

func pyDepths(tokens []pyToken) []int {
	depths := make([]int, len(tokens))
	depth := 0
	for i, token := range tokens {
		if token.kind == pyPunct && (token.text == ")" || token.text == "]" || token.text == "}") {
			if depth > 0 {
				depth--
			}
		}
		depths[i] = depth
		if token.kind == pyPunct && (token.text == "(" || token.text == "[" || token.text == "{") {
			depth++
		}
	}
	return depths
}

func pyClosing(tokens []pyToken, open int) (int, bool) {
	if open < 0 || open >= len(tokens) || tokens[open].kind != pyPunct {
		return 0, false
	}
	var stack []byte
	for i := open; i < len(tokens); i++ {
		if tokens[i].kind != pyPunct {
			continue
		}
		switch tokens[i].text {
		case "(", "[", "{":
			stack = append(stack, tokens[i].text[0])
		case ")", "]", "}":
			if len(stack) == 0 {
				return 0, false
			}
			expected := map[byte]byte{')': '(', ']': '[', '}': '{'}[tokens[i].text[0]]
			if stack[len(stack)-1] != expected {
				return 0, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func pySplitExpr(tokens []pyToken, start, end int) [][]pyToken {
	var args [][]pyToken
	argStart := start
	depth := 0
	for i := start; i < end; i++ {
		if tokens[i].kind != pyPunct {
			continue
		}
		switch tokens[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				if argStart < i {
					args = append(args, tokens[argStart:i])
				}
				argStart = i + 1
			}
		}
	}
	if argStart < end {
		args = append(args, tokens[argStart:end])
	}
	return args
}

func pyJoinedStrings(tokens []pyToken) (string, bool) {
	if len(tokens) == 0 {
		return "", false
	}
	var out strings.Builder
	for _, token := range tokens {
		if token.kind != pyString || !token.literal {
			return "", false
		}
		out.WriteString(token.text)
	}
	return out.String(), true
}

func pyStringListAt(tokens []pyToken, open int) ([]string, bool) {
	if open >= len(tokens) || tokens[open].kind != pyPunct ||
		(tokens[open].text != "[" && tokens[open].text != "(") {
		return nil, false
	}
	close, ok := pyClosing(tokens, open)
	if !ok {
		return nil, false
	}
	args := pySplitExpr(tokens, open+1, close)
	if len(args) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(args))
	for _, arg := range args {
		value, ok := pyJoinedStrings(arg)
		if !ok {
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

func pyDottedCall(tokens []pyToken, end int) (string, int, bool) {
	start := end
	for start >= 2 && tokens[start-1].text == "." && tokens[start-2].kind == pyIdent {
		start -= 2
	}
	if start > 0 && tokens[start-1].text == "." {
		return "", 0, false
	}
	var out strings.Builder
	for i := start; i <= end; i++ {
		if (i-start)%2 == 0 {
			if tokens[i].kind != pyIdent {
				return "", 0, false
			}
		} else if tokens[i].text != "." {
			return "", 0, false
		}
		out.WriteString(tokens[i].text)
	}
	return out.String(), start, true
}

func pyExecCall(name string) bool {
	parts := strings.Split(name, ".")
	last := parts[len(parts)-1]
	if len(parts) == 2 {
		switch parts[0] {
		case "subprocess":
			switch last {
			case "run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput":
				return true
			}
		case "os":
			if last == "system" || last == "popen" || strings.HasPrefix(last, "exec") || strings.HasPrefix(last, "spawn") {
				return true
			}
		case "commands":
			return last == "getoutput" || last == "getstatusoutput"
		case "asyncio":
			return last == "create_subprocess_shell" || last == "create_subprocess_exec"
		}
		return false
	}
	if len(parts) != 1 {
		return false
	}
	switch name {
	case "system", "popen", "run", "call", "check_call", "check_output", "Popen",
		"getoutput", "getstatusoutput", "create_subprocess_shell", "create_subprocess_exec":
		return true
	}
	return false
}

func pyAppendArgOps(ops *[]pyDirOp, arg []pyToken, at int, commands map[string]string, argvs map[string][]string) {
	if len(arg) >= 2 && arg[0].kind == pyIdent && arg[1].text == "=" {
		arg = arg[2:]
	}
	if argv, ok := pyStringListAt(arg, 0); ok {
		pyAppendArgvOps(ops, argv, at)
		return
	}
	for len(arg) >= 2 && arg[0].kind == pyPunct && arg[0].text == "(" && arg[len(arg)-1].text == ")" {
		if close, ok := pyClosing(arg, 0); !ok || close != len(arg)-1 {
			break
		}
		arg = arg[1 : len(arg)-1]
	}
	if argv, ok := pyStringListAt(arg, 0); ok {
		pyAppendArgvOps(ops, argv, at)
		return
	}
	if command, ok := pyJoinedStrings(arg); ok {
		*ops = append(*ops, pyDirOp{at: at, shell: command})
		return
	}
	if len(arg) == 1 && arg[0].kind == pyIdent {
		if command, ok := commands[arg[0].text]; ok {
			*ops = append(*ops, pyDirOp{at: at, shell: command})
		}
		if argv, ok := argvs[arg[0].text]; ok {
			pyAppendArgvOps(ops, argv, at)
		}
		return
	}
}

func pyAppendArgvOps(ops *[]pyDirOp, argv []string, at int) {
	if len(argv) == 0 {
		return
	}
	prog := filepath.Base(argv[0])
	if prog != "git" && prog != "git.exe" {
		return
	}
	*ops = append(*ops, pyDirOp{at: at, args: argv[1:]})
}

// NeutralizePython uses workdir as the original workspace.
func NeutralizePython(workdir, code string, environ []string) ([]string, bool, error) {
	return NeutralizePythonWithin(workdir, workdir, code, environ)
}

// NeutralizePythonWithin applies the same ownership guard as shell commands.
// Literal chdir candidates accumulate across Python operations; a child shell's
// cwd stays in that child. The script itself is not executed.
func NeutralizePythonWithin(workspace, workdir, code string, environ []string) ([]string, bool, error) {
	return neutralizeHostRepos(workspace, environ, func(add func(string, []string, []string)) error {
		cwds := []string{workdir}
		add(workdir, nil, nil)
		for _, op := range pythonDirOps(code) {
			if op.shell != "" {
				if _, err := walkBashGit(cwds, op.shell, add); err != nil {
					return err
				}
				continue
			}
			for _, cwd := range cwds {
				if !op.chdir {
					add(cwd, op.args, nil)
					continue
				}
				next := joinAbs(cwd, op.path)
				if !containsDir(cwds, next) {
					if len(cwds) >= maxCwdCandidates {
						return errCwdLimit
					}
					cwds = append(cwds, next)
				}
				add(next, nil, nil)
			}
		}
		return nil
	})
}

// cwdSet is the set of directories a shell could be in at one point of a
// command. exact is false when the analysis cannot bound the outcome: an
// unparseable command, a non-literal cd, or a loop whose body moves the shell.
type cwdSet struct {
	dirs  []string
	exact bool
}

const maxCwdCandidates = 32

var errCwdLimit = fmt.Errorf("git policy: more than %d possible working directories", maxCwdCandidates)

const maxGitPolicyMetadataBytes = 4 << 20

func containsDir(dirs []string, dir string) bool {
	for _, d := range dirs {
		if d == dir {
			return true
		}
	}
	return false
}

func (w *bashGitWalk) include(set *cwdSet, dir string) {
	dir = filepath.Clean(dir)
	if containsDir(set.dirs, dir) {
		return
	}
	if len(set.dirs) >= maxCwdCandidates {
		w.err = errCwdLimit
		return
	}
	set.dirs = append(set.dirs, dir)
}

func (w *bashGitWalk) union(a, b cwdSet) cwdSet {
	out := cwdSet{dirs: append([]string(nil), a.dirs...), exact: a.exact && b.exact}
	for _, d := range b.dirs {
		w.include(&out, d)
	}
	return out
}

func walkBashGit(starts []string, command string, add func(dir string, args []string, env []string)) (cwdSet, error) {
	w := bashGitWalk{add: add}
	in := cwdSet{exact: true}
	for _, d := range starts {
		w.include(&in, d)
	}
	if w.err != nil || len(in.dirs) == 0 || strings.TrimSpace(command) == "" {
		return in, w.err
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		for _, d := range in.dirs {
			add(d, nil, nil)
		}
		in.exact = false
		return in, nil
	}
	out := w.stmts(f.Stmts, in)
	return out, w.err
}

// IsLocalShellCommand reports whether command ends in a local shell (bash,
// sh, zsh, ...) rather than an interactive program such as ssh, a database
// client or a REPL. Only a local shell session should treat later PTY input
// as local shell syntax.
func IsLocalShellCommand(command string) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	var lastArgv []string
	syntax.Walk(f, func(n syntax.Node) bool {
		if call, ok := n.(*syntax.CallExpr); ok {
			if argv := callArgv(call); len(argv) > 0 {
				lastArgv = argv
			}
		}
		return true
	})
	last := localShellProgram(lastArgv)
	switch last {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "fish":
		return true
	}
	return false
}

// localShellProgram unwraps transparent command launchers without treating
// arbitrary interactive programs (such as ssh) as local shells.
func localShellProgram(argv []string) string {
	for len(argv) > 0 {
		program := filepath.Base(argv[0])
		switch program {
		case "env":
			argv = envCommand(argv[1:])
		case "command", "nohup":
			argv = argv[1:]
		default:
			return strings.TrimPrefix(program, "-")
		}
	}
	return ""
}

// envCommand skips common env options and NAME=VALUE assignments, returning
// the command env will exec. Unknown options are left unclassified rather than
// guessed, which keeps remote and interactive sessions out of local parsing.
func envCommand(args []string) []string {
	for i := 0; i < len(args); {
		arg := args[i]
		switch {
		case arg == "--":
			return args[i+1:]
		case arg == "-i", arg == "--ignore-environment":
			i++
		case arg == "-u", arg == "--unset", arg == "-C", arg == "--chdir", arg == "--argv0":
			if i+1 >= len(args) {
				return nil
			}
			i += 2
		case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--chdir="), strings.HasPrefix(arg, "--argv0="):
			i++
		case strings.HasPrefix(arg, "-"):
			if len(arg) > 2 && (strings.HasPrefix(arg, "-u") || strings.HasPrefix(arg, "-C")) {
				i++
				continue
			}
			return nil
		case isEnvAssignment(arg):
			i++
		default:
			return args[i:]
		}
	}
	return nil
}

func isEnvAssignment(arg string) bool {
	key, _, ok := strings.Cut(arg, "=")
	if !ok || key == "" {
		return false
	}
	for i, r := range key {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

type bashGitWalk struct {
	add func(dir string, args []string, env []string)
	err error
}

func (w *bashGitWalk) stmts(stmts []*syntax.Stmt, in cwdSet) cwdSet {
	for _, st := range stmts {
		if w.err != nil {
			break
		}
		in = w.stmt(st, in)
	}
	return in
}

func (w *bashGitWalk) stmt(st *syntax.Stmt, in cwdSet) cwdSet {
	if st == nil || st.Cmd == nil {
		return in
	}
	for _, redirect := range st.Redirs {
		w.substitutions(redirect, in)
	}
	// Background jobs run in a subshell: their cd cannot move the parent.
	if st.Background || st.Coprocess {
		w.cmd(st.Cmd, in)
		return in
	}
	return w.cmd(st.Cmd, in)
}

func (w *bashGitWalk) cmd(cmd syntax.Command, in cwdSet) cwdSet {
	w.substitutions(cmd, in)
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return w.call(c, in)
	case *syntax.BinaryCmd:
		switch c.Op {
		case syntax.Pipe, syntax.PipeAll:
			// Each pipeline segment runs in its own subshell.
			w.stmt(c.X, in)
			w.stmt(c.Y, in)
			return in
		case syntax.AndStmt, syntax.OrStmt:
			// The right side runs only when the left side's status allows it,
			// so the shell may stay where the left side left it.
			afterX := w.stmt(c.X, in)
			// A failed left side can also leave the shell where it started -
			// "cd a || cd b" runs the second cd from the start directory when
			// "a" does not exist - so the right side is analyzed from both.
			return w.union(afterX, w.stmt(c.Y, w.union(in, afterX)))
		default:
			return w.stmt(c.Y, w.stmt(c.X, in))
		}
	case *syntax.Subshell:
		w.stmts(c.Stmts, in)
		return in
	case *syntax.Block:
		return w.stmts(c.Stmts, in)
	case *syntax.IfClause:
		return w.ifClause(c, in)
	case *syntax.WhileClause:
		return w.loop(in, c.Cond, c.Do, maxCwdCandidates)
	case *syntax.ForClause:
		limit := maxCwdCandidates
		if words, ok := c.Loop.(*syntax.WordIter); ok && words.InPos.IsValid() {
			limit = len(words.Items)
			for _, item := range words.Items {
				if value, literal := wordLiteral(item); !literal || strings.ContainsAny(value, "*?[{") {
					limit = maxCwdCandidates
					break
				}
			}
		}
		return w.loop(in, nil, c.Do, limit)
	case *syntax.CaseClause:
		out := in
		for _, item := range c.Items {
			out = w.union(out, w.stmts(item.Stmts, in))
		}
		return out
	case *syntax.FuncDecl:
		// The body runs only when called; neutralize calls in it from here,
		// but a cd inside does not move the caller.
		w.stmt(c.Body, in)
		return in
	case *syntax.TimeClause:
		return w.stmt(c.Stmt, in)
	case *syntax.CoprocClause:
		w.stmt(c.Stmt, in)
		return in
	default:
		return in
	}
}

// substitutions analyzes command and process substitutions in a command's
// words. They run in subshells with the current directory, so their internal
// cd is discarded. Child statements are skipped here because cmd/stmt handle
// them in the parent's control-flow context.
func (w *bashGitWalk) substitutions(node syntax.Node, in cwdSet) {
	if node == nil {
		return
	}
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			return false
		case *syntax.CmdSubst:
			w.stmts(n.Stmts, in)
			return false
		case *syntax.ProcSubst:
			w.stmts(n.Stmts, in)
			return false
		default:
			return true
		}
	})
}

// Revisit the loop only from newly reachable directories. A literal for
// list bounds the number of iterations, even if more directories exist.
func (w *bashGitWalk) loop(in cwdSet, cond, body []*syntax.Stmt, limit int) cwdSet {
	out := in
	for i := 0; i < limit && w.err == nil; i++ {
		n := len(out.dirs)
		afterCond := w.stmts(cond, in)
		afterBody := w.stmts(body, afterCond)
		out = w.union(out, w.union(afterCond, afterBody))
		if len(out.dirs) == n {
			break
		}
		in = cwdSet{dirs: out.dirs[n:], exact: out.exact}
	}
	return out
}

func (w *bashGitWalk) ifClause(c *syntax.IfClause, in cwdSet) cwdSet {
	afterCond := w.stmts(c.Cond, in)
	out := w.union(afterCond, w.stmts(c.Then, afterCond))
	if c.Else != nil {
		out = w.union(out, w.ifClause(c.Else, afterCond))
	}
	return out
}

func (w *bashGitWalk) call(call *syntax.CallExpr, in cwdSet) cwdSet {
	argv := callArgv(call)
	if len(argv) == 0 {
		return in
	}
	env := callEnv(call)
	prog := filepath.Base(argv[0])
	switch {
	case prog == "cd":
		pathWord, ok := cdOperand(call.Args)
		if !ok {
			in.exact = false
			return in
		}
		path, literal := wordLiteral(pathWord)
		if !literal || path == "" {
			in.exact = false
			return in
		}
		out := cwdSet{exact: in.exact}
		for _, d := range in.dirs {
			next := joinAbs(d, path)
			w.add(next, nil, env)
			// A failed cd leaves the shell where it started. Keep the
			// intended target too, since earlier commands may create it.
			if info, err := os.Lstat(next); err != nil || !info.IsDir() {
				w.include(&out, d)
			}
			w.include(&out, next)
		}
		return out
	case prog == "git":
		for _, d := range in.dirs {
			w.add(d, argv[1:], env)
		}
	case strings.HasPrefix(prog, "git-"):
		for _, d := range in.dirs {
			w.add(d, append([]string{strings.TrimPrefix(prog, "git-")}, argv[1:]...), env)
		}
	}
	return in
}

func cdOperand(args []*syntax.Word) (*syntax.Word, bool) {
	afterOptions := false
	for i := 1; i < len(args); i++ {
		value, literal := wordLiteral(args[i])
		if !literal {
			return nil, false
		}
		if value == "--" {
			afterOptions = true
			i++
			if i >= len(args) {
				return nil, false
			}
			return args[i], true
		}
		if !afterOptions && value == "-" {
			return nil, false
		}
		if !strings.HasPrefix(value, "-") {
			return args[i], true
		}
		for _, flag := range value[1:] {
			if !strings.ContainsRune("LPe@", flag) {
				return nil, false
			}
		}
	}
	return nil, false
}

// callEnv returns literal command-local Git directory assignments.
func callEnv(call *syntax.CallExpr) []string {
	var out []string
	for _, a := range call.Assigns {
		if a == nil || a.Name == nil || a.Value == nil || a.Append || a.Naked || a.Index != nil || a.Array != nil {
			continue
		}
		if a.Name.Value != "GIT_DIR" && a.Name.Value != "GIT_COMMON_DIR" {
			continue
		}
		val, ok := wordLiteral(a.Value)
		if !ok {
			continue
		}
		out = append(out, a.Name.Value+"="+val)
	}
	return out
}

func callArgv(call *syntax.CallExpr) []string {
	out := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		s, _ := wordLiteral(w)
		out = append(out, s)
	}
	return out
}

func wordLiteral(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	if s := w.Lit(); s != "" {
		return s, true
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch t := p.(type) {
		case *syntax.Lit:
			b.WriteString(t.Value)
		case *syntax.SglQuoted:
			b.WriteString(t.Value)
		case *syntax.DblQuoted:
			for _, pp := range t.Parts {
				lit, ok := pp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}
