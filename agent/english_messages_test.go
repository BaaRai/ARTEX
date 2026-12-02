package agent

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/mkilijanek/Norma/noa"
	actool "github.com/mkilijanek/Norma/tool"
)

func hasChinese(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || r == 0x3002 {
			return true
		}
	}
	return false
}

// The SDK is a module dependency, so its sources are read from the module cache
// rather than a vendored copy: no non-test Go source of it may carry a Chinese
// string literal, since those reach the model as system messages.
func TestSDKSystemMessageLiteralsAreEnglish(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/mkilijanek/Norma").Output()
	if err != nil {
		t.Fatalf("locate the SDK module: %v", err)
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		t.Fatal("the SDK module has no source directory")
	}
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		tree, err := parser.ParseFile(token.NewFileSet(), path, body, 0)
		if err != nil {
			return err
		}
		checked++
		ast.Inspect(tree, func(node ast.Node) bool {
			if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if value, err := strconv.Unquote(lit.Value); err == nil && hasChinese(value) {
					t.Errorf("untranslated system literal in %s", rel)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatalf("no Go sources found under %s", root)
	}
}

func TestShellMetadataAndValidationMessagesAreEnglish(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "0")
	for _, tool := range actool.ShellSessionTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if hasChinese(tool.Description() + string(schema)) {
			t.Errorf("Chinese tool metadata: %s", tool.Name())
		}
		res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
		if err != nil || !res.IsError {
			t.Fatalf("expected missing-manager error for %s: %v", tool.Name(), err)
		}
		for _, block := range res.Content {
			if !strings.Contains(block.Text, "background task manager") {
				t.Errorf("unexpected message: %q", block.Text)
			}
		}
	}
}

func TestEnglishNoticesPreserveOriginalCommandOutput(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "0")
	mgr, err := actool.NewManager("english-message-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Cleanup()
	const evidence = "原始证据"
	task, err := mgr.Spawn(actool.SpawnSpec{Command: "printf %s " + evidence, Kind: actool.KindBash})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Background(task.ID)
	if _, done := mgr.Wait(t.Context(), task.ID, 5*time.Second); !done {
		t.Fatal("fixture did not finish")
	}
	output, err := mgr.Output(task.ID, 4096)
	if err != nil || output != evidence {
		t.Fatalf("raw output changed: %q %v", output, err)
	}
	notices := mgr.DrainNotifications()
	if len(notices) != 1 || !strings.Contains(notices[0].Summary, "completed (exit 0). Use TaskOutput or Read") {
		t.Fatalf("completion message: %+v", notices)
	}
	archive := string(noa.RenderArchive(noa.ArchiveRenderInput{BlockID: "fixture", Tier: noa.Tier(1), Summary: evidence}))
	if !strings.Contains(archive, "# Archive fixture") || !strings.Contains(archive, "**Summary**") || !strings.Contains(archive, evidence) {
		t.Fatal("archive labels or original evidence changed")
	}
}
