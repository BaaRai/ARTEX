package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every image the repository's Dockerfiles build from must be pinned by
// digest (tag@sha256:...), so a rebuild runs the reviewed base and not
// whatever the tag points to that day. Dependabot keeps the digests current.
func TestDockerfileBaseImagesArePinnedByDigest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "docker", "Dockerfile*"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join("..", "egress-guard", "Dockerfile"))
	for _, want := range []string{"Dockerfile", "Dockerfile.runner", "Dockerfile.worker", "Dockerfile.egress-proxy"} {
		found := false
		for _, f := range files {
			if filepath.Base(f) == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s not found next to the module root", want)
		}
	}
	digest := regexp.MustCompile(`^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		stages := map[string]bool{}
		froms := 0
		for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			froms++
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") {
				args = args[1:]
			}
			if len(args) == 0 {
				t.Errorf("%s:%d: FROM without an image", f, i+1)
				continue
			}
			image := args[0]
			if !stages[strings.ToLower(image)] && image != "scratch" && !digest.MatchString(image) {
				t.Errorf("%s:%d: FROM %s is not pinned as tag@sha256:<digest>", f, i+1, image)
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
				stages[strings.ToLower(args[2])] = true
			}
		}
		if froms == 0 {
			t.Errorf("%s: no FROM line", f)
		}
	}
}
