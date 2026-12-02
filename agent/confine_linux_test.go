//go:build linux

package agent

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfineChild is the confined process of TestConfineToDirRefusesLinksOutOfTheTaskDirectory:
// Landlock is irreversible for a process, so the parent starts the test binary again.
func TestConfineChild(t *testing.T) {
	dir := os.Getenv("ARTEX_CONFINE_CHILD_DIR")
	if dir == "" {
		t.Skip("helper of the confinement test")
	}
	root := filepath.Dir(dir)
	if err := ConfineToDir(dir); err != nil {
		os.Stdout.WriteString("CONFINE-ERR " + err.Error() + "\n")
		return
	}
	check := func(name string, err error, wantOK bool) {
		got := err == nil
		verdict := "ok"
		if got != wantOK {
			verdict = "WRONG"
		}
		os.Stdout.WriteString(name + "=" + verdict + "\n")
	}
	_, err := os.ReadFile(filepath.Join(dir, "ok.txt"))
	check("read-own-file", err, true)
	_, err = os.ReadFile(filepath.Join(dir, "inlink"))
	check("follow-link-inside", err, true)
	_, err = os.ReadFile(filepath.Join(dir, "leak"))
	check("follow-relative-link-to-another-task", err, false)
	_, err = os.ReadFile(filepath.Join(dir, "abs"))
	check("follow-absolute-link-out", err, false)
	_, err = os.ReadDir(filepath.Join(dir, "dirleak"))
	check("list-through-a-link-out", err, false)
	check("write-own-dir", os.WriteFile(filepath.Join(dir, "new.txt"), []byte("x"), 0o600), true)
	check("write-through-a-link-out", os.WriteFile(filepath.Join(dir, "wleak"), []byte("x"), 0o600), false)
	check("write-beside-the-task", os.WriteFile(filepath.Join(root, "outside.txt"), []byte("x"), 0o600), false)
	_, err = os.ReadFile("/etc/passwd")
	check("read-system-file", err, true)

	// The SDK Read tool, as the helper runs it.
	for name, p := range map[string]string{"tool-read-own": filepath.Join(dir, "ok.txt"), "tool-read-leak": filepath.Join(dir, "leak")} {
		in, _ := json.Marshal(map[string]any{"file_path": p})
		resp := toolfsRun(newFileTool("Read"), toolfsRequest{Tool: "Read", Input: in, WorkingDir: dir})
		out := strings.Join(resp.Texts, "\n") + resp.Error
		secret := strings.Contains(out, "TASK_B_SECRET")
		switch name {
		case "tool-read-own":
			check(name, nil, !secret && strings.Contains(out, "own-content"))
		default:
			check(name, nil, !secret)
		}
	}
}

func TestConfineToDirRefusesLinksOutOfTheTaskDirectory(t *testing.T) {
	root := t.TempDir()
	taskA, taskB := filepath.Join(root, "taskA"), filepath.Join(root, "taskB")
	for _, d := range []string{taskA, taskB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secretKey := filepath.Join(root, "secret.key")
	for p, c := range map[string]string{
		filepath.Join(taskA, "ok.txt"): "own-content",
		filepath.Join(taskB, "secret"): "TASK_B_SECRET",
		secretKey:                      "TASK_B_SECRET",
	} {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The links a worker can plant: text that only means something on the panel.
	for name, target := range map[string]string{
		"leak": "../taskB/secret", "abs": secretKey, "dirleak": "../taskB", "inlink": "ok.txt", "wleak": "../taskB/new",
	} {
		if err := os.Symlink(target, filepath.Join(taskA, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Control: without the confinement the planted links do lead out of the task directory.
	for _, l := range []string{"leak", "abs"} {
		if b, err := os.ReadFile(filepath.Join(taskA, l)); err != nil || string(b) != "TASK_B_SECRET" {
			t.Fatalf("control: link %s does not reach the secret (%v): the test would prove nothing", l, err)
		}
	}
	// AllThreadsSyscall, which the confinement needs, is not available in a cgo binary (the race
	// detector's test binary is one), and production's artex is static: build the child that way.
	child := filepath.Join(t.TempDir(), "agent.test")
	build := exec.Command("go", "test", "-c", "-o", child, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the static test binary: %v\n%s", err, out)
	}
	cmd := exec.Command(child, "-test.run=^TestConfineChild$", "-test.v")
	cmd.Env = append(os.Environ(), "ARTEX_CONFINE_CHILD_DIR="+taskA)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined child failed: %v\n%s", err, out)
	}
	text := string(out)
	if strings.Contains(text, "CONFINE-ERR") && strings.Contains(text, "no Landlock") {
		t.Skipf("Landlock is not available here: %s", strings.TrimSpace(text))
	}
	t.Logf("confined child:\n%s", text)
	if strings.Contains(text, "WRONG") || !strings.Contains(text, "tool-read-leak=ok") || !strings.Contains(text, "follow-absolute-link-out=ok") {
		t.Fatalf("confinement is not what it should be:\n%s", text)
	}
	if _, err := os.Stat(filepath.Join(taskB, "new")); err == nil {
		t.Fatal("a write went through a link into another task")
	}
}
