// Imprime, para cada arquivo .go de um pacote, as declaracoes top-level com
// faixa de linhas exata (go/parser): arquivo<TAB>kind<TAB>recv<TAB>nome<TAB>ini<TAB>fim
// Uso: go run tmp_decls.go <diretorio-do-pacote>
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

func recvOf(ft *ast.FuncType) string {
	if ft == nil || ft.Params == nil || len(ft.Params.List) == 0 {
		return ""
	}
	fl := ft.Params.List[0]
	if len(fl.Names) == 0 {
		return "?"
	}
	return fl.Names[0].Name
}

func main() {
	dir := os.Args[1]
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "PARSE_FAIL %s: %v\n", name, err)
			continue
		}
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				r := ""
				if x.Recv != nil && len(x.Recv.List) > 0 {
					r = recvOf(x.Type)
				}
				start := fset.Position(x.Pos()).Line
				end := fset.Position(x.End()).Line
				fmt.Printf("%s\tfunc\t%s\t%s\t%d\t%d\n", name, r, x.Name.Name, start, end)
			case *ast.GenDecl:
				kind := "gen"
				switch x.Tok {
				case token.VAR:
					kind = "var"
				case token.CONST:
					kind = "const"
				case token.TYPE:
					kind = "type"
				case token.IMPORT:
					kind = "import"
				}
				if len(x.Specs) == 0 {
					continue
				}
				for _, s := range x.Specs {
					nm := ""
					switch sp := s.(type) {
					case *ast.ValueSpec:
						if len(sp.Names) > 0 {
							nm = sp.Names[0].Name
						}
					case *ast.TypeSpec:
						nm = sp.Name.Name
					}
					start := fset.Position(x.Pos()).Line
					end := fset.Position(x.End()).Line
					fmt.Printf("%s\t%s\t\t%s\t%d\t%d\n", name, kind, nm, start, end)
				}
			}
		}
	}
}
