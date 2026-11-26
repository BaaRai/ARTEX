package llmreplay

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// moduleRoot finds the directory of go.mod above the test's working directory
// and returns it with the module path.
func moduleRoot(t *testing.T) (root, module string) {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		f, err := os.Open(filepath.Join(dir, "go.mod"))
		if err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
					return dir, strings.Trim(strings.TrimSpace(rest), `"`)
				}
			}
			t.Fatalf("%s/go.mod has no module line", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the working directory")
		}
		dir = parent
	}
}

// packageFiles lists the Go files of the package directory and of the
// binaries below cmd/, with or without the test files.
func packageFiles(t *testing.T, tests bool) []string {
	t.Helper()
	var out []string
	for _, pat := range []string{"*.go", filepath.Join("cmd", "*", "*.go")} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			if !tests && strings.HasSuffix(f, "_test.go") {
				continue
			}
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// ---- I2: the standard library only

// projectImports lists the imports of a source file that are not standard
// library packages. A path whose first element has no dot is the standard
// library. The binaries may import the package itself.
func projectImports(filename string, src []byte, module string, allowSelf bool) []string {
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.ImportsOnly)
	if err != nil {
		return []string{filename + ": does not parse"}
	}
	var out []string
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		first, _, _ := strings.Cut(p, "/")
		if !strings.Contains(first, ".") && p != "C" {
			continue
		}
		if allowSelf && p == module+"/llmreplay" {
			continue
		}
		out = append(out, filename+": imports "+p)
	}
	return out
}

func TestImportsAreStandardLibraryOnly(t *testing.T) {
	_, module := moduleRoot(t)
	files := packageFiles(t, true)
	if len(files) == 0 {
		t.Fatal("no Go files found")
	}
	var bad []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, projectImports(f, src, module, strings.HasPrefix(f, "cmd"+string(filepath.Separator)))...)
	}
	if len(bad) > 0 {
		t.Fatalf("llmreplay must import the standard library only:\n%s", strings.Join(bad, "\n"))
	}
}

func TestProjectImportCheckerSeesAProjectImport(t *testing.T) {
	const module = "example.test/mod"
	cases := []struct {
		name, src string
		self      bool
		want      int
	}{
		{"project package", "package p\nimport \"example.test/mod/llmrec\"\n", false, 1},
		{"third party", "package p\nimport _ \"github.com/x/y\"\n", false, 1},
		{"the harness package from the library", "package p\nimport \"example.test/mod/llmreplay\"\n", false, 1},
		{"the harness package from a binary", "package p\nimport \"example.test/mod/llmreplay\"\n", true, 0},
		{"another project package from a binary", "package p\nimport \"example.test/mod/agent\"\n", true, 1},
		{"standard library", "package p\nimport (\"net/http\"; \"crypto/sha256\"; \"go/ast\")\n", false, 0},
		{"cgo", "package p\nimport \"C\"\n", false, 1},
	}
	for _, tc := range cases {
		if got := projectImports("x.go", []byte(tc.src), module, tc.self); len(got) != tc.want {
			t.Errorf("%s: %v, want %d finding(s)", tc.name, got, tc.want)
		}
	}
}

// ---- I1: the shipped binaries do not contain the harness

func TestShippedBinariesDoNotContainTheHarness(t *testing.T) {
	root, module := moduleRoot(t)
	cmd := exec.Command("go", "list", "-deps", "./cmd/artex", "./cmd/artex-signal")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		msg := err.Error()
		if ee, ok := err.(*exec.ExitError); ok {
			msg += ": " + strings.TrimSpace(string(ee.Stderr))
		}
		t.Fatalf("go list -deps failed: %s", msg)
	}
	pkgs := strings.Fields(string(out))
	seen := map[string]bool{}
	for _, p := range pkgs {
		seen[p] = true
		for _, el := range strings.Split(p, "/") {
			if el == "llmreplay" || el == "replaytest" {
				t.Errorf("a shipped binary depends on %s", p)
			}
		}
	}
	for _, want := range []string{module + "/cmd/artex", module + "/cmd/artex-signal"} {
		if !seen[want] {
			t.Errorf("go list -deps did not list %s: the check did not see the binaries", want)
		}
	}
}

// ---- I3: no connection, no process

var forbiddenImports = map[string]bool{"os/exec": true, "net/http/httputil": true, "crypto/tls": true, "syscall": true, "unsafe": true}

var dialMethods = map[string]bool{"Dial": true, "DialContext": true, "DialTLS": true, "DialTLSContext": true, "DialTimeout": true}

// forbiddenSelector says whether pkg.name is a client, a dialer, a resolver or
// a proxy helper.
func forbiddenSelector(pkg, name string) bool {
	switch pkg {
	case "net/http":
		switch name {
		case "Client", "DefaultClient", "DefaultTransport", "Transport", "Get", "Post", "Head", "PostForm", "ProxyFromEnvironment", "ProxyURL":
			return true
		}
	case "net":
		return strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Lookup") || name == "Dialer" || name == "Resolver" || name == "DefaultResolver"
	case "crypto/tls":
		return true
	case "syscall":
		// Only the binaries may name the two signals that stop them.
		return name != "SIGTERM" && name != "SIGINT"
	}
	return false
}

func importName(path string, spec *ast.ImportSpec) string {
	if spec.Name != nil {
		return spec.Name.Name
	}
	parts := strings.Split(path, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && len(last) > 1 && last[0] == 'v' {
		if _, err := strconv.Atoi(last[1:]); err == nil {
			return parts[len(parts)-2]
		}
	}
	return last
}

// isBinaryFile says whether a file belongs to a binary below cmd/.
func isBinaryFile(filename string) bool {
	return strings.HasPrefix(filepath.ToSlash(filename), "cmd/")
}

// forbiddenUses lists the places a source file imports a forbidden package or
// uses a client, dialer, resolver or proxy helper. A finding names the file,
// the line and the rule; it holds no source text.
func forbiddenUses(filename string, src []byte) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{filename + ": does not parse"}
	}
	var out []string
	at := func(p token.Pos, what string) {
		out = append(out, filename+":"+strconv.Itoa(fset.Position(p).Line)+": "+what)
	}
	names := map[string]string{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if forbiddenImports[p] && !(p == "syscall" && isBinaryFile(filename)) {
			at(imp.Pos(), "imports "+p)
		}
		n := importName(p, imp)
		switch {
		case n == "." && (p == "net" || p == "net/http" || p == "crypto/tls"):
			at(imp.Pos(), "dot import of "+p)
		case n != "_" && n != ".":
			names[n] = p
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok {
			if p, ok := names[id.Name]; ok && forbiddenSelector(p, sel.Sel.Name) {
				at(sel.Pos(), "uses "+p+"."+sel.Sel.Name)
				return true
			}
		}
		if dialMethods[sel.Sel.Name] {
			at(sel.Pos(), "uses a dial method "+sel.Sel.Name)
		}
		return true
	})
	return out
}

func TestNoClientDialerOrProcessInPackage(t *testing.T) {
	files := packageFiles(t, false)
	if len(files) < 5 {
		t.Fatalf("only %d non-test files found", len(files))
	}
	var bad []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, forbiddenUses(f, src)...)
	}
	if len(bad) > 0 {
		t.Fatalf("llmreplay must not connect out or start a process:\n%s", strings.Join(bad, "\n"))
	}
}

func TestForbiddenUseCheckerSeesEveryForbiddenUse(t *testing.T) {
	imports := []string{"os/exec", "net/http/httputil", "crypto/tls", "syscall", "unsafe"}
	for _, p := range imports {
		src := "package p\nimport _ \"" + p + "\"\n"
		if got := forbiddenUses("x.go", []byte(src)); len(got) == 0 {
			t.Errorf("import of %s not seen", p)
		}
	}
	uses := map[string]string{
		"http.Client":               `import "net/http"; var _ http.Client`,
		"http.DefaultClient":        `import "net/http"; var _ = http.DefaultClient`,
		"http.DefaultTransport":     `import "net/http"; var _ = http.DefaultTransport`,
		"http.Transport":            `import "net/http"; var _ http.Transport`,
		"http.Get":                  `import "net/http"; var _ = http.Get`,
		"http.Post":                 `import "net/http"; var _ = http.Post`,
		"http.Head":                 `import "net/http"; var _ = http.Head`,
		"http.PostForm":             `import "net/http"; var _ = http.PostForm`,
		"http.ProxyFromEnvironment": `import "net/http"; var _ = http.ProxyFromEnvironment`,
		"http.ProxyURL":             `import "net/http"; var _ = http.ProxyURL`,
		"net.Dial":                  `import "net"; var _ = net.Dial`,
		"net.DialTimeout":           `import "net"; var _ = net.DialTimeout`,
		"net.DialTCP":               `import "net"; var _ = net.DialTCP`,
		"net.Dialer":                `import "net"; var _ net.Dialer`,
		"net.LookupHost":            `import "net"; var _ = net.LookupHost`,
		"net.LookupIP":              `import "net"; var _ = net.LookupIP`,
		"net.Resolver":              `import "net"; var _ net.Resolver`,
		"net.DefaultResolver":       `import "net"; var _ = net.DefaultResolver`,
		"an aliased import":         `import h "net/http"; var _ = h.DefaultClient`,
		"a dot import":              `import . "net/http"`,
		"a dial method":             `func f(d interface{ DialContext() }) { d.DialContext() }`,
	}
	for name, body := range uses {
		src := "package p\n" + body + "\n"
		if got := forbiddenUses("x.go", []byte(src)); len(got) == 0 {
			t.Errorf("%s not seen", name)
		}
	}
	clean := map[string]string{
		"a listener":                `import "net"; var _ = net.Listen`,
		"an http server":            `import "net/http"; var _ http.Server; var _ = http.StatusOK; var _ http.Handler`,
		"a local type named Client": `type Client struct{}; var _ Client`,
		"a field named Get":         `type T struct{ Get int }; var _ = T{}.Get`,
		"an address":                `import "net/netip"; var _ = netip.ParseAddr`,
	}
	for name, body := range clean {
		src := "package p\n" + body + "\n"
		if got := forbiddenUses("x.go", []byte(src)); len(got) != 0 {
			t.Errorf("%s flagged: %v", name, got)
		}
	}
	// A binary may name the signals that stop it, and nothing else of syscall.
	sig := "package p\nimport \"syscall\"\nvar _ = syscall.SIGTERM\n"
	if got := forbiddenUses("cmd/x/main.go", []byte(sig)); len(got) != 0 {
		t.Errorf("a binary naming SIGTERM was flagged: %v", got)
	}
	if got := forbiddenUses("x.go", []byte(sig)); len(got) == 0 {
		t.Error("the package importing syscall was not flagged")
	}
	if got := forbiddenUses("cmd/x/main.go", []byte("package p\nimport \"syscall\"\nvar _ = syscall.Exec\n")); len(got) == 0 {
		t.Error("a binary using syscall.Exec was not flagged")
	}
	got := forbiddenUses("x.go", []byte("package p\nimport \"net/http\"\nvar _ = http.DefaultClient\n"))
	if len(got) != 1 || strings.Contains(got[0], "DefaultClient\n") || !strings.HasPrefix(got[0], "x.go:3:") {
		t.Errorf("finding format: %v", got)
	}
}

// ---- AC9: the guard tests of the count type

var numericTypeNames = map[string]bool{"int": true, "int8": true, "int16": true, "int32": true, "int64": true, "uint": true, "uint8": true, "uint16": true,
	"uint32": true, "uint64": true, "uintptr": true, "float32": true, "float64": true, "byte": true, "rune": true, "complex64": true, "complex128": true}

// numericExports lists the exported functions and methods of a source file
// that return a number, directly or in a slice, map or pointer, including a
// number type declared in the file.
func numericExports(filename string, src []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{filename + ": does not parse"}
	}
	local := map[string]bool{}
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.TYPE {
			for _, s := range gd.Specs {
				ts := s.(*ast.TypeSpec)
				if id, ok := ts.Type.(*ast.Ident); ok && numericTypeNames[id.Name] {
					local[ts.Name.Name] = true
				}
			}
		}
	}
	var out []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || !fd.Name.IsExported() || fd.Type.Results == nil {
			continue
		}
		name := fd.Name.Name
		if fd.Recv != nil && len(fd.Recv.List) == 1 {
			rt := fd.Recv.List[0].Type
			if st, ok := rt.(*ast.StarExpr); ok {
				rt = st.X
			}
			id, ok := rt.(*ast.Ident)
			if !ok || !id.IsExported() {
				continue
			}
			name = id.Name + "." + name
		}
		numeric := false
		for _, r := range fd.Type.Results.List {
			ast.Inspect(r.Type, func(n ast.Node) bool {
				if at, ok := n.(*ast.ArrayType); ok {
					// []byte is bytes, not a number.
					if id, ok := at.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
						return false
					}
				}
				if id, ok := n.(*ast.Ident); ok && (numericTypeNames[id.Name] || local[id.Name]) {
					numeric = true
				}
				return true
			})
		}
		if numeric {
			out = append(out, name)
		}
	}
	return out
}

func isConstExpr(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return isConstExpr(t.X)
	case *ast.UnaryExpr:
		return isConstExpr(t.X)
	case *ast.BinaryExpr:
		return isConstExpr(t.X) && isConstExpr(t.Y)
	}
	return false
}

// divisionFindings reports, for a source file outside the package, a division
// that is not between constants when the file can read a count as a number:
// it imports the package, or it declares a struct whose "n" JSON field is a
// number (a count cell decoded into a number). A file that imports the package
// and also reflect is reported too: a count cannot be walked by reflection.
func divisionFindings(filename string, src []byte, module string) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{filename + ": does not parse"}
	}
	importsPkg, importsReflect := false, false
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if p == module+"/llmreplay" || strings.HasPrefix(p, module+"/llmreplay/") {
			importsPkg = true
		}
		if p == "reflect" {
			importsReflect = true
		}
	}
	tainted := importsPkg
	ast.Inspect(f, func(n ast.Node) bool {
		st, ok := n.(*ast.StructType)
		if !ok {
			return true
		}
		for _, fld := range st.Fields.List {
			if fld.Tag == nil {
				continue
			}
			tag := reflect.StructTag(strings.Trim(fld.Tag.Value, "`")).Get("json")
			key, _, _ := strings.Cut(tag, ",")
			if key != "n" {
				continue
			}
			if id, ok := fld.Type.(*ast.Ident); ok && numericTypeNames[id.Name] {
				tainted = true
			}
		}
		return true
	})
	if !tainted {
		return nil
	}
	var out []string
	at := func(p token.Pos, what string) {
		out = append(out, filename+":"+strconv.Itoa(fset.Position(p).Line)+": "+what)
	}
	if importsPkg && importsReflect {
		out = append(out, filename+": imports reflect next to the harness package")
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch t := n.(type) {
		case *ast.BinaryExpr:
			if t.Op == token.QUO && !isConstExpr(t) {
				at(t.Pos(), "division in a file that can read counts")
			}
		case *ast.AssignStmt:
			if t.Tok == token.QUO_ASSIGN {
				at(t.Pos(), "division in a file that can read counts")
			}
		}
		return true
	})
	return out
}

// divisionsOutside walks every Go file of the repository outside the harness
// package and its binaries and nested modules.
func divisionsOutside(t *testing.T, root, module string) (found []string, scanned int) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch {
			case rel == "llmreplay", d.Name() == ".git", d.Name() == "node_modules", d.Name() == "testdata":
				return filepath.SkipDir
			case path != root:
				if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
					return filepath.SkipDir // a nested module cannot import this one
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		found = append(found, divisionFindings(rel, src, module)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found, scanned
}
