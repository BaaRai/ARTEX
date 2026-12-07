package server

// Onda 15 — estrutura: as regras que até aqui viviam só em prosa no
// ARCHITECTURE.md passam a ter teste. Três delas já eram verdade (nenhum ciclo de
// import, só cmd/* importa server, camada baixa não importa camada alta) e ficam
// como GUARDA contra regressão. A quarta é um orçamento deliberadamente abaixo da
// medição de hoje: o pacote server tinha 41.654 linhas de prod quando esta onda
// começou, e o budget registrado é 40.000 para obrigar a extração do subsistema de
// browser compartilhado (1.970 linhas, zero métodos em *Server, dependência só de
// stdlib + websocket) para o próprio pacote. Um orçamento estourado não se ignora:
// ou divide-se o pacote ou re-registra-se o número com motivo no commit.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const archDoc = "../docs/ARCHITECTURE.md"

var internalPrefix = "github.com/Autumn-27/artex"

// skipDirs are not Go packages of this repo (frontend, VCS, tooling caches).
var skipDirs = map[string]bool{"node_modules": true, ".git": true, "web": true, "dist": true, "data": true}

type pkgInfo struct {
	importPath string
	dir        string
	prodLines  int
	testLines  int
	imports    map[string]bool // internal imports only
}

// walkPackages parses every non-generated .go file once and returns both the line
// census and the internal import graph. Using go/parser (not regex) means a build
// tag or a multi-line import block cannot hide a dependency from the layering rules.
func walkPackages(t *testing.T) map[string]*pkgInfo {
	t.Helper()
	root := ".."
	out := map[string]*pkgInfo{}
	fset := token.NewFileSet()

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if skipDirs[info.Name()] || path == root {
				if skipDirs[info.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.SkipObjectResolution)
		if perr != nil {
			t.Errorf("parse %s: %v", path, perr)
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		pkgDir := filepath.ToSlash(filepath.Dir(rel))
		if pkgDir == "." {
			pkgDir = "(root)"
		}
		ip := internalPrefix
		if pkgDir != "(root)" {
			ip = internalPrefix + "/" + pkgDir
		}
		p, ok := out[ip]
		if !ok {
			p = &pkgInfo{importPath: ip, dir: pkgDir, imports: map[string]bool{}}
			out[ip] = p
		}
		isTest := strings.HasSuffix(rel, "_test.go")
		body, berr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if berr != nil {
			return berr
		}
		n := 0
		for _, line := range strings.Split(string(body), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		if isTest {
			p.testLines += n
		} else {
			p.prodLines += n
		}
		for _, imp := range file.Imports {
			q := strings.Trim(imp.Path.Value, `"`)
			if q == internalPrefix || strings.HasPrefix(q, internalPrefix+"/") {
				short := strings.TrimPrefix(q, internalPrefix)
				short = strings.TrimPrefix(short, "/")
				if short == "" {
					short = "(root)"
				}
				p.imports[short] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}

// TestPackageBudgetRatchet keeps the ARCHITECTURE.md budget table honest and forces
// growth to be a decision instead of a default.
func TestPackageBudgetRatchet(t *testing.T) {
	pkgs := walkPackages(t)

	raw, err := os.ReadFile(archDoc)
	if err != nil {
		t.Fatalf("read %s: %v", archDoc, err)
	}
	doc := string(raw)

	start := strings.Index(doc, "### Package structure register")
	if start < 0 {
		t.Fatal("ARCHITECTURE.md sem a seção 'Package structure register'")
	}
	section := doc[start:]
	if end := strings.Index(section[1:], "\n## "); end >= 0 {
		section = section[:end+1]
	}

	// \x60 é crase: padrão em string interpretada para casar `pacote` sem abrir mão
	// do raw string (que não aceitaria \\s). Duas colunas numéricas = medição e budget.
	rowRe := regexp.MustCompile("(?m)^\\|\\s*\x60([^\x60]+)\x60\\s*\\|\\s*(\\d+)\\s*\\|\\s*(\\d+)\\s*\\|")
	rows := rowRe.FindAllStringSubmatch(section, -1)
	if len(rows) < 8 {
		t.Fatalf("parsed %d budget rows — expected the whole register table", len(rows))
	}

	const driftTolerance = 500
	registered := map[string]int{}
	for _, r := range rows {
		name, measured, want := r[1], r[2], r[3]
		budget, cerr := strconv.Atoi(want)
		if cerr != nil {
			t.Errorf("budget inválido para %s: %q", name, want)
			continue
		}
		registered[name] = budget
		p, ok := pkgs[internalPrefix+"/"+name]
		if name == "(root)" {
			p, ok = pkgs["(root)"]
		}
		if !ok {
			t.Errorf("register cita pacote %q que não existe (ou sumiu)", name)
			continue
		}
		docN, _ := strconv.Atoi(measured)
		if d := p.prodLines - docN; d > driftTolerance || -d > driftTolerance {
			t.Errorf("%s: registro diz %s linhas de prod, realidade é %d (delta %+d, tolerância %d) — recontar",
				name, measured, p.prodLines, d, driftTolerance)
		}
		if p.prodLines > budget {
			t.Errorf("%s: %d linhas de prod, budget registrado %d — divida o pacote ou reregistre o número com motivo",
				name, p.prodLines, budget)
		}
	}
}

// TestOnlyCmdImportsServer: server é a raiz de composição. Se um pacote de domínio
// passar a importar server, a seta de dependência inverte e o grafo vira spaghetti.
func TestOnlyCmdImportsServer(t *testing.T) {
	pkgs := walkPackages(t)
	for ip, p := range pkgs {
		if !p.imports["server"] {
			continue
		}
		short := strings.TrimPrefix(ip, internalPrefix+"/")
		if !strings.HasPrefix(short, "cmd/") && short != "(root)" {
			t.Errorf("%s importa server — só cmd/* deveria importar a raiz de composição", short)
		}
	}
}

// lowLevel/highLevel são as duas pontas da camada declarada na arquitetura.
var lowLevel = []string{
	"db", "intercept", "cvss", "validators", "quota", "knowledge", "llmrec",
	"report", "notify", "guard", "archivestore", "canary", "egress", "config",
	"traffic/hookvm", "traffic/rewrite",
}

var highLevel = []string{
	"server", "agent", "sandbox", "traffic", "sidequestion", "chatbridge",
	"llmpool", "mcphttp", "hardening",
}

// TestLayerDirection: uma camada baixa nunca importa uma alta. As exceções são
// explícitas e documentadas na mesma tabela que o teste lê.
func TestLayerDirection(t *testing.T) {
	pkgs := walkPackages(t)
	raw, err := os.ReadFile(archDoc)
	if err != nil {
		t.Fatalf("read %s: %v", archDoc, err)
	}
	doc := string(raw)

	exceptions := map[string]map[string]bool{}
	exRe := regexp.MustCompile("(?m)^-\\s*\x60([^\x60]+)\x60\\s*(?:→|->)\\s*\x60([^\x60]+)\x60")
	start := strings.Index(doc, "### Layer rules")
	if start < 0 {
		t.Fatal("ARCHITECTURE.md sem a seção 'Layer rules'")
	}
	section := doc[start:]
	if end := strings.Index(section[1:], "\n### "); end >= 0 {
		section = section[:end+1]
	}
	for _, m := range exRe.FindAllStringSubmatch(section, -1) {
		from, to := m[1], m[2]
		if exceptions[from] == nil {
			exceptions[from] = map[string]bool{}
		}
		exceptions[from][to] = true
	}

	high := map[string]bool{}
	for _, h := range highLevel {
		high[h] = true
	}
	for _, p := range pkgs {
		short := strings.TrimPrefix(p.importPath, internalPrefix+"/")
		isLow := false
		for _, l := range lowLevel {
			if l == short {
				isLow = true
				break
			}
		}
		if !isLow {
			continue
		}
		for dep := range p.imports {
			if !high[dep] {
				continue
			}
			if exceptions[short][dep] {
				continue
			}
			t.Errorf("%s → %s viola a direção de camada (exceção registrada em ARCHITECTURE.md)", short, dep)
		}
	}
}

// TestNoImportCycles walks the internal graph and reports every cycle it finds.
func TestNoImportCycles(t *testing.T) {
	pkgs := walkPackages(t)

	const (
		white = 0
		grey  = 1
		black = 2
	)
	color := map[string]int{}
	var path []string

	var visit func(string)
	visit = func(node string) {
		color[node] = grey
		path = append(path, node)
		p := pkgs[node]
		if p == nil {
			color[node] = black
			return
		}
		for dep := range p.imports {
			switch color[dep] {
			case grey:
				cycle := append([]string{}, path...)
				for i, s := range cycle {
					if s == dep {
						cycle = cycle[i:]
						break
					}
				}
				names := make([]string, 0, len(cycle))
				for _, s := range cycle {
					names = append(names, strings.TrimPrefix(s, internalPrefix+"/"))
				}
				t.Errorf("ciclo de import: %s", strings.Join(append(names, dep), " → "))
			case white:
				visit(dep)
			}
		}
		path = path[:len(path)-1]
		color[node] = black
	}

	for node := range pkgs {
		if color[node] == white {
			visit(node)
		}
	}
}
