package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// "New file" sends create=true. A name that is already taken must be refused and
// must not empty the existing file; saving in the editor still overwrites.
func TestFSWriteFileCreateKeepsExistingFile(t *testing.T) {
	root := t.TempDir()
	skillMD := filepath.Join(root, "demo", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillMD), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillMD, []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{skillDir: root}
	for _, tc := range []struct {
		name, file, content string
		create              bool
		status              int
		want                string
	}{
		{"create on an existing file", "SKILL.md", "", true, http.StatusConflict, "ORIGINAL"},
		{"create a new file", "scripts/run.sh", "", true, http.StatusOK, ""},
		{"save the new file", "scripts/run.sh", "echo ok", false, http.StatusOK, "echo ok"},
		{"create again after saving", "scripts/run.sh", "", true, http.StatusConflict, "echo ok"},
		{"create with content", "SKILL.md", "CONTENT", true, http.StatusBadRequest, "ORIGINAL"},
		{"save an existing file", "SKILL.md", "EDITED", false, http.StatusOK, "EDITED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsWriteFile(rr, skillReq(http.MethodPut, "demo", tc.file, map[string]any{"content": tc.content, "create": tc.create}))
			if rr.Code != tc.status {
				t.Fatalf("status = %d (%s), want %d", rr.Code, rr.Body, tc.status)
			}
			got, err := os.ReadFile(filepath.Join(root, "demo", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("content = %q, want %q", got, tc.want)
			}
		})
	}
}
