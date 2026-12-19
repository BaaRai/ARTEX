package gitpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxWalk = 40

// FindGitDir locates the .git directory a git invocation would use.
// It understands chained global -C, --git-dir and GIT_DIR, and otherwise walks
// parents from the resulting directory. Subcommand options such as
// `git commit -C <hash>` are ignored. An empty path and a nil error means no
// repository is visible yet. A symlink anywhere on the path is an error.
func FindGitDir(cwd string, args []string, environ []string) (string, error) {
	base, err := resolveNoFollow(cwd)
	if err != nil {
		if os.IsNotExist(err) {
			base = filepath.Clean(cwd)
		} else {
			return "", err
		}
	}
	fromCmd := ""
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
		case a == "--git-dir" && i+1 < limit:
			fromCmd = args[i+1]
			i++
		case strings.HasPrefix(a, "--git-dir="):
			fromCmd = strings.TrimPrefix(a, "--git-dir=")
		}
	}
	if fromCmd != "" {
		p, err := joinNoFollow(base, fromCmd)
		if err != nil {
			return "", err
		}
		return resolveGit(p)
	}
	if v := environValue(environ, "GIT_DIR"); v != "" {
		p, err := joinNoFollow(base, v)
		if err != nil {
			return "", err
		}
		return resolveGit(p)
	}
	dir := base
	for n := 0; n < maxWalk; n++ {
		g, err := resolveGit(filepath.Join(dir, ".git"))
		if err != nil || g != "" {
			return g, err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", nil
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

func joinNoFollow(base, p string) (string, error) {
	joined := joinAbs(base, p)
	out, err := resolveNoFollow(joined)
	if err != nil {
		if os.IsNotExist(err) {
			return filepath.Clean(joined), nil
		}
		return "", err
	}
	return out, nil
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
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4096 {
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
	joined := joinAbs(filepath.Dir(path), target)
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

// NeutralizeDir rewrites gitDir/config and disables non-sample hooks, then the
// same for commondir, config.worktree, .git/modules and .git/worktrees.
func NeutralizeDir(gitDir string) (removed []string, hooks bool, err error) {
	return neutralizeDirSeen(gitDir, map[string]bool{})
}

func neutralizeDirSeen(gitDir string, seen map[string]bool) (removed []string, hooks bool, err error) {
	gitDir = filepath.Clean(gitDir)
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
		return removed, false, err
	}
	hooks = h

	// extensions.worktreeConfig often lives in the common config, not in this
	// directory. Strip config.worktree whenever the file is there.
	r, err := neutralizeNamedConfig(gitDir, "config.worktree")
	if err != nil {
		return removed, hooks, err
	}
	removed = append(removed, r...)

	common, err := readCommondir(gitDir)
	if err != nil {
		return removed, hooks, err
	}
	if common != "" {
		r, h, err := neutralizeDirSeen(common, seen)
		if err != nil {
			return removed, hooks, err
		}
		removed = append(removed, r...)
		hooks = hooks || h
	}

	r, h, err = neutralizeNested(gitDir, "modules", seen)
	if err != nil {
		return removed, hooks, err
	}
	removed = append(removed, r...)
	hooks = hooks || h

	r, h, err = neutralizeNested(gitDir, "worktrees", seen)
	if err != nil {
		return removed, hooks, err
	}
	removed = append(removed, r...)
	hooks = hooks || h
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

func neutralizeNested(gitDir, name string, seen map[string]bool) (removed []string, hooks bool, err error) {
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
		r, h, nerr := neutralizeDirSeen(dir, seen)
		if nerr != nil {
			return nerr
		}
		removed = append(removed, r...)
		hooks = hooks || h
		return nil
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

// NeutralizeHost strips repositories the host command can see: the working
// directory, a `cd` target, and each `git` / `git -C` invocation in command.
func NeutralizeHost(workdir, command string, environ []string) (removed []string, hooks bool, err error) {
	seen := map[string]bool{}
	add := func(dir string, args []string) {
		g, ferr := FindGitDir(dir, args, environ)
		if ferr != nil {
			if err == nil {
				err = ferr
			}
			return
		}
		if g == "" || seen[g] {
			return
		}
		seen[g] = true
		r, h, nerr := NeutralizeDir(g)
		if nerr != nil {
			if err == nil {
				err = nerr
			}
			return
		}
		removed = append(removed, r...)
		hooks = hooks || h
	}
	if workdir != "" {
		add(workdir, nil)
	}
	if strings.TrimSpace(command) != "" {
		walkBashGit(workdir, command, add)
	}
	return removed, hooks, err
}

// CommandCwd is the directory a later command in the same shell would use
// after command. A parse failure leaves start unchanged.
func CommandCwd(start, command string) string {
	if strings.TrimSpace(command) == "" {
		return start
	}
	return walkBashGit(start, command, func(string, []string) {})
}

var (
	pyChdirSQ = regexp.MustCompile(`os\.chdir\(\s*'([^']*)'`)
	pyChdirDQ = regexp.MustCompile(`os\.chdir\(\s*"([^"]*)"`)
	pyGitCSQ  = regexp.MustCompile(`(?m)(?:^|[^\w./-])git(?:\.exe)?\s+-C\s*'([^']+)'`)
	pyGitCDQ  = regexp.MustCompile(`(?m)(?:^|[^\w./-])git(?:\.exe)?\s+-C\s*"([^"]+)"`)
	pyGitCRaw = regexp.MustCompile(`(?m)(?:^|[^\w./-])git(?:\.exe)?\s+-C\s*([^\s'"]+)`)
	pyGitArg  = []*regexp.Regexp{
		regexp.MustCompile(`'-C'\s*,\s*'([^']+)'`),
		regexp.MustCompile(`"-C"\s*,\s*"([^"]+)"`),
		regexp.MustCompile(`'-C'\s*,\s*"([^"]+)"`),
		regexp.MustCompile(`"-C"\s*,\s*'([^']+)'`),
	}
)

// NeutralizePython strips the working directory and any repository a Python
// script names with os.chdir or git -C. The script itself is not executed.
func NeutralizePython(workdir, code string, environ []string) (removed []string, hooks bool, err error) {
	note := func(r []string, h bool, nerr error) {
		removed = append(removed, r...)
		hooks = hooks || h
		if nerr != nil && err == nil {
			err = nerr
		}
	}
	r, h, nerr := NeutralizeHost(workdir, "", environ)
	note(r, h, nerr)
	for _, dir := range pythonChdirs(code) {
		abs := dir
		if !filepath.IsAbs(dir) && workdir != "" {
			abs = filepath.Join(workdir, dir)
		}
		r, h, nerr = NeutralizeHost(abs, "", environ)
		note(r, h, nerr)
	}
	if cmd := pythonGitCommand(code); cmd != "" {
		r, h, nerr = NeutralizeHost(workdir, cmd, environ)
		note(r, h, nerr)
	}
	return removed, hooks, err
}

func pythonChdirs(code string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{pyChdirSQ, pyChdirDQ} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if len(m) > 1 && m[1] != "" {
				out = append(out, m[1])
			}
		}
	}
	return out
}

func pythonGitCommand(code string) string {
	var b strings.Builder
	add := func(p string) {
		if p == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("git -C ")
		b.WriteString(shellQuote(p))
	}
	for _, re := range []*regexp.Regexp{pyGitCSQ, pyGitCDQ, pyGitCRaw} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if len(m) > 1 {
				add(m[1])
			}
		}
	}
	for _, re := range pyGitArg {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if len(m) > 1 {
				add(m[1])
			}
		}
	}
	return b.String()
}

func shellQuote(p string) string {
	if p == "" || strings.ContainsAny(p, " \t'\"$`\\;&|<>(){}") {
		return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	}
	return p
}

func walkBashGit(workdir, command string, add func(dir string, args []string)) string {
	cwd := workdir
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		add(workdir, nil)
		return cwd
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		argv := callArgv(call)
		if len(argv) == 0 {
			return true
		}
		prog := filepath.Base(argv[0])
		switch {
		case prog == "cd" && len(argv) > 1:
			cwd = joinAbs(cwd, argv[1])
			add(cwd, nil)
		case prog == "git":
			add(cwd, argv[1:])
		case strings.HasPrefix(prog, "git-"):
			add(cwd, append([]string{strings.TrimPrefix(prog, "git-")}, argv[1:]...))
		}
		return true
	})
	return cwd
}

func callArgv(call *syntax.CallExpr) []string {
	out := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		if s := wordLit(w); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func wordLit(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if s := w.Lit(); s != "" {
		return s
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
				if lit, ok := pp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}
