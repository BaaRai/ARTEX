package skillsync

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

// snapshot returns path -> content+mode of everything below root, for byte-identity checks.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, p)
		fi, _ := os.Lstat(p)
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			out[rel] = string(b) + "|" + fi.Mode().String()
		} else {
			out[rel] = "<" + fi.Mode().String() + ">"
		}
		return nil
	})
	return out
}

func dirs(t *testing.T) (live, dist string) {
	t.Helper()
	base := t.TempDir()
	live, dist = filepath.Join(base, "live"), filepath.Join(base, "dist")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, dist, "alpha/SKILL.md", "alpha v1", 0o644)
	write(t, dist, "alpha/scripts/run.sh", "#!/bin/sh\necho 1\n", 0o755)
	write(t, dist, "beta/SKILL.md", "beta v1", 0o644)
	return live, dist
}

func run(t *testing.T, live, dist, ver string, dry bool) *Report {
	t.Helper()
	r, err := Run(Options{Live: live, Dist: dist, Version: ver, DryRun: dry})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) > 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	return r
}

func TestFreshEmptyDirectory(t *testing.T) {
	live, dist := dirs(t)
	r := run(t, live, dist, "v1", false)
	if !slices.Equal(r.Added, []string{"alpha", "beta"}) {
		t.Fatalf("added = %v", r.Added)
	}
	if read(t, live, "alpha/scripts/run.sh") != "#!/bin/sh\necho 1\n" || read(t, live, "beta/SKILL.md") != "beta v1" {
		t.Fatal("content differs")
	}
	if fi, _ := os.Stat(filepath.Join(live, "alpha/scripts/run.sh")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("exec bit lost: %v", fi.Mode())
	}
	if !exists(live, ManifestName) {
		t.Fatal("no manifest")
	}
}

func TestModesIgnoreUmask(t *testing.T) {
	live, dist := dirs(t)
	old := umaskSet(0o077)
	defer umaskSet(old)
	run(t, live, dist, "v1", false)
	for _, rel := range []string{"alpha", "alpha/SKILL.md", ManifestName} {
		fi, _ := os.Stat(filepath.Join(live, rel))
		want := os.FileMode(0o644)
		if fi.IsDir() {
			want = 0o755
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %v, want %v", rel, fi.Mode().Perm(), want)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			t.Errorf("%s is group/other writable", rel)
		}
	}
}

func TestNewSkillExistingUntouched(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "mine/SKILL.md", "mine", 0o644)
	write(t, live, "alpha/SKILL.md", "alpha edited", 0o644)
	write(t, dist, "gamma/SKILL.md", "gamma v1", 0o644)
	before := snapshot(t, filepath.Join(live, "alpha"))
	beforeMine := snapshot(t, filepath.Join(live, "mine"))
	beforeBeta := snapshot(t, filepath.Join(live, "beta"))
	r := run(t, live, dist, "v2", false)
	if !slices.Equal(r.Added, []string{"gamma"}) {
		t.Fatalf("added = %v", r.Added)
	}
	if !maps(before, snapshot(t, filepath.Join(live, "alpha"))) || !maps(beforeMine, snapshot(t, filepath.Join(live, "mine"))) || !maps(beforeBeta, snapshot(t, filepath.Join(live, "beta"))) {
		t.Fatal("an existing skill changed")
	}
}

func maps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestUnmodifiedBuiltinIsUpdated(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
	write(t, dist, "alpha/new.txt", "new file", 0o644)
	os.Remove(filepath.Join(dist, "alpha/scripts/run.sh"))
	r := run(t, live, dist, "v2", false)
	if !slices.Equal(r.Updated, []string{"alpha"}) {
		t.Fatalf("updated = %v", r.Updated)
	}
	if read(t, live, "alpha/SKILL.md") != "alpha v2" || !exists(live, "alpha/new.txt") || exists(live, "alpha/scripts/run.sh") {
		t.Fatal("skill not replaced as a whole")
	}
	if !strings.Contains(read(t, live, ManifestName), `"v2"`) {
		t.Fatal("manifest not updated")
	}
	entries, _ := os.ReadDir(live)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sync-") {
			t.Fatalf("temporary leftover %s", e.Name())
		}
	}
	if left, _ := os.ReadDir(filepath.Join(live, workDirName)); len(left) != 0 {
		t.Fatalf("work directory not empty: %v", left)
	}
}

func TestModifiedKeptAndReported(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "alpha/SKILL.md", "alpha edited", 0o644)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
	r := run(t, live, dist, "v2", false)
	if !slices.Equal(r.KeptModified, []string{"alpha"}) || len(r.Updated) != 0 {
		t.Fatalf("report %+v", r)
	}
	if read(t, live, "alpha/SKILL.md") != "alpha edited" {
		t.Fatal("local edit lost")
	}
	if read(t, live, ".shipped/alpha/SKILL.md") != "alpha v2" {
		t.Fatal("no .shipped copy")
	}
	// the side copy is not a skill and does not sit inside the live skill
	if exists(live, "alpha/.shipped") {
		t.Fatal("shipped copy mixed into the live skill")
	}
	// a third version replaces the side copy; the operator's copy is still untouched
	write(t, dist, "alpha/SKILL.md", "alpha v3", 0o644)
	run(t, live, dist, "v3", false)
	if read(t, live, ".shipped/alpha/SKILL.md") != "alpha v3" || read(t, live, "alpha/SKILL.md") != "alpha edited" {
		t.Fatal("side copy not refreshed")
	}
}

func TestModifiedWithoutNewerShippedIsNotNewer(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "alpha/SKILL.md", "alpha edited", 0o644)
	r := run(t, live, dist, "v1", false)
	if len(r.KeptModified) != 1 || exists(live, ".shipped") || r.Changed() {
		t.Fatalf("no newer version, nothing to write: %+v", r)
	}
}

func TestUntrackedIsOperatorOwned(t *testing.T) {
	live, dist := dirs(t)
	write(t, live, "alpha/SKILL.md", "pre-existing different", 0o644)
	write(t, live, "beta/SKILL.md", "beta v1", 0o644) // identical to shipped, no manifest: adopted
	r := run(t, live, dist, "v1", false)
	if !slices.Equal(r.KeptUntracked, []string{"alpha"}) || !slices.Equal(r.Adopted, []string{"beta"}) {
		t.Fatalf("report %+v", r)
	}
	if read(t, live, "alpha/SKILL.md") != "pre-existing different" || exists(live, ".shipped") {
		t.Fatal("untracked skill touched")
	}
	// adopted skill now follows the image
	write(t, dist, "beta/SKILL.md", "beta v2", 0o644)
	r = run(t, live, dist, "v2", false)
	if !slices.Equal(r.Updated, []string{"beta"}) || !slices.Equal(r.KeptUntracked, []string{"alpha"}) {
		t.Fatalf("report %+v", r)
	}
}

func TestLocalOnlyAndRemovedUpstream(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "mine/SKILL.md", "mine", 0o644)
	os.RemoveAll(filepath.Join(dist, "beta"))
	before := snapshot(t, live)
	r := run(t, live, dist, "v2", false)
	if !slices.Equal(r.KeptLocal, []string{"mine"}) || !slices.Equal(r.RemovedUpstream, []string{"beta"}) {
		t.Fatalf("report %+v", r)
	}
	after := snapshot(t, live)
	for _, n := range []string{"mine/SKILL.md", "beta/SKILL.md"} {
		if before[n] != after[n] {
			t.Fatalf("%s changed", n)
		}
	}
}

func TestIdempotent(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "alpha/SKILL.md", "edited", 0o644)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
	write(t, dist, "gamma/SKILL.md", "g", 0o644)
	run(t, live, dist, "v2", false)
	first := snapshot(t, live)
	r := run(t, live, dist, "v2", false)
	if r.Changed() || len(r.Added)+len(r.Updated) != 0 || !strings.Contains(r.Summary(), "nothing to do") {
		t.Fatalf("second run not a no-op: %s", r.Summary())
	}
	if !maps(first, snapshot(t, live)) {
		t.Fatal("second run changed the tree")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, live, "alpha/SKILL.md", "edited", 0o644)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
	write(t, dist, "beta/SKILL.md", "beta v2", 0o644)
	write(t, dist, "gamma/SKILL.md", "g", 0o644)
	before := snapshot(t, live)
	r := run(t, live, dist, "v2", true)
	if !slices.Equal(r.Added, []string{"gamma"}) || !slices.Equal(r.Updated, []string{"beta"}) || !slices.Equal(r.KeptModified, []string{"alpha"}) {
		t.Fatalf("dry-run report %+v", r)
	}
	if !maps(before, snapshot(t, live)) {
		t.Fatal("dry run wrote")
	}
	// dry run on a live directory that does not exist yet does not create it
	missing := filepath.Join(t.TempDir(), "nope")
	r2, err := Run(Options{Live: missing, Dist: dist, DryRun: true})
	if err != nil || len(r2.Added) != 3 || exists(filepath.Dir(missing), "nope") {
		t.Fatalf("dry run on missing dir: %v %+v", err, r2)
	}
}

// An interrupted run leaves temporary directories and possibly a manifest that lags behind; every
// skill is still complete in its old or new state and the next run converges.
func TestInterruptedRunLeavesOldOrNew(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)

	// crash while staging: a half-written temp directory next to a complete live skill
	write(t, live, workDirName+"/alpha-123/SKILL.md", "half", 0o644)
	if read(t, live, "alpha/SKILL.md") != "alpha v1" {
		t.Fatal("old state expected")
	}
	// crash after the swap, before the manifest was written: live is new, manifest still old
	if err := os.WriteFile(filepath.Join(live, "alpha/SKILL.md"), []byte("alpha v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	// crash in a rename-pair swap: old copy parked, skill missing
	write(t, live, workDirName+"/old-beta-456/SKILL.md", "beta v1", 0o644)
	os.RemoveAll(filepath.Join(live, "beta"))

	r := run(t, live, dist, "v2", false)
	if exists(live, workDirName+"/alpha-123") || exists(live, workDirName+"/old-beta-456") {
		t.Fatal("stale directories not cleaned")
	}
	if read(t, live, "beta/SKILL.md") != "beta v1" || read(t, live, "alpha/SKILL.md") != "alpha v2" {
		t.Fatal("skills not whole")
	}
	if len(r.Updated) != 0 || len(r.KeptModified) != 0 {
		t.Fatalf("lagging manifest misread as local edit: %+v", r)
	}
}

func TestSwapByRenameKeepsEitherState(t *testing.T) {
	live := t.TempDir()
	write(t, live, "a/SKILL.md", "old", 0o644)
	write(t, live, workDirName+"/a-1/SKILL.md", "new", 0o644)
	if err := swapByRename(filepath.Join(live, workDirName, "a-1"), filepath.Join(live, "a"), live, "a"); err != nil {
		t.Fatal(err)
	}
	if read(t, live, "a/SKILL.md") != "new" || read(t, live, workDirName+"/a-1/SKILL.md") != "old" {
		t.Fatal("swap result wrong")
	}
}

func TestSymlinkInShippedSkillIsRefused(t *testing.T) {
	live, dist := dirs(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(dist, "beta", "link")); err != nil {
		t.Skip(err)
	}
	r, err := Run(Options{Live: live, Dist: dist})
	if err != nil || len(r.Errors) != 1 || !slices.Equal(r.Added, []string{"alpha"}) || exists(live, "beta") {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestBadManifestStops(t *testing.T) {
	live, dist := dirs(t)
	write(t, live, ManifestName, "{not json", 0o644)
	if _, err := Run(Options{Live: live, Dist: dist}); err == nil {
		t.Fatal("expected an error")
	}
	if exists(live, "alpha") {
		t.Fatal("wrote despite bad manifest")
	}
}

func TestSameDirectoryRefused(t *testing.T) {
	_, dist := dirs(t)
	if _, err := Run(Options{Live: dist, Dist: dist}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSummaryIsContentFree(t *testing.T) {
	live, dist := dirs(t)
	write(t, dist, "alpha/SKILL.md", "SECRET-BODY", 0o644)
	r := run(t, live, dist, "v1", false)
	if strings.Contains(r.Summary(), "SECRET-BODY") || !strings.Contains(r.Summary(), "added=2[alpha,beta]") {
		t.Fatal(r.Summary())
	}
}

// No staging directory may look like a skill to the loader (<entry>/SKILL.md directly below the live directory).
func TestWorkDirIsNeverASkill(t *testing.T) {
	live, dist := dirs(t)
	run(t, live, dist, "v1", false)
	write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
	write(t, live, "beta/SKILL.md", "edited", 0o644)
	write(t, dist, "beta/SKILL.md", "beta v2", 0o644)
	run(t, live, dist, "v2", false)
	entries, _ := os.ReadDir(live)
	for _, e := range entries {
		if e.IsDir() && exists(live, e.Name()+"/SKILL.md") && !slices.Contains([]string{"alpha", "beta"}, e.Name()) {
			t.Fatalf("%s looks like a skill", e.Name())
		}
	}
}

func TestLinkedWorkDirsAreRefused(t *testing.T) {
	for _, name := range []string{ShippedDirName, workDirName} {
		live, dist := dirs(t)
		run(t, live, dist, "v1", false)
		outside := t.TempDir()
		write(t, outside, "keep.txt", "keep", 0o600)
		if err := os.Chmod(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(live, name)); err != nil {
			t.Skip(err)
		}
		write(t, live, "alpha/SKILL.md", "edited", 0o644)
		write(t, dist, "alpha/SKILL.md", "alpha v2", 0o644)
		write(t, dist, "gamma/SKILL.md", "g", 0o644)
		r, err := Run(Options{Live: live, Dist: dist})
		if name == workDirName {
			if err == nil {
				t.Fatalf("%s: expected an error", name)
			}
		} else if err != nil || len(r.Errors) == 0 {
			t.Fatalf("%s: want a per-skill error, got %v %+v", name, err, r)
		}
		if read(t, outside, "keep.txt") != "keep" {
			t.Fatal("wrote through the link")
		}
		if es, _ := os.ReadDir(outside); len(es) != 1 {
			t.Fatalf("%s: files appeared outside: %v", name, es)
		}
		if fi, _ := os.Stat(outside); fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: mode of the link target changed to %v", name, fi.Mode().Perm())
		}
	}
}
