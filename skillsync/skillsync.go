// Package skillsync brings the live skills directory up to date with the skills shipped in the
// image, without destroying local work.
//
// The shipped set is a directory next to the binary (/app/skills.dist in the image) that no volume
// shadows. The live directory is the one the server loads (config.SkillDir, usually a host mount).
// A manifest in the live directory (.artex-shipped.json) records, per skill, the content hash that
// an earlier run installed. For a skill present in both places that gives three cases:
//
//   - the live copy still has the recorded hash: an unmodified built-in, replaced by the shipped one;
//   - the live copy differs: operator-owned, kept; the newer shipped copy is placed in
//     .shipped/<skill>/ (a hidden directory the skill loader ignores), never into the live skill;
//   - no manifest entry: operator-owned, kept and reported, except that a copy byte-identical to the
//     shipped one is adopted into the manifest (nothing is changed on disk but the manifest).
//
// Nothing is ever deleted from a skill directory except the sync's own temporary directories and the
// previous version of a skill that was just replaced. Every skill is written to a temporary directory
// in the live directory and swapped in with one rename, so a run that is interrupted leaves each
// skill in its old or its new state. Files are created 0644 (0755 where the source is executable) and
// directories 0755 whatever the umask: the sync never makes anything writable for the tool user.
// The package copies only from the shipped directory; it never touches the database or the network.
package skillsync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// ManifestName is the manifest file in the live directory.
	ManifestName = ".artex-shipped.json"
	// ShippedDirName holds the newer shipped copies of locally modified skills, below the live directory.
	ShippedDirName = ".shipped"

	// workDirName is the hidden directory below the live directory where copies are staged before
	// they are renamed into place. It has no SKILL.md at its top, so it is never loaded as a skill
	// (the skill loader reads <entry>/SKILL.md only one level down).
	workDirName = ".artex-sync"
	oldPrefix   = "old-"

	manifestVersion = 1
)

// Options configures one run.
type Options struct {
	Live    string // live skills directory (written)
	Dist    string // shipped skills directory (read only)
	Version string // image version recorded in the manifest
	DryRun  bool   // compute and report, write nothing
}

// Report lists skills by name, per outcome. It carries no file content.
type Report struct {
	DryRun          bool
	Added           []string // shipped, missing locally: added
	Updated         []string // unmodified built-in: replaced by the newer shipped version
	KeptModified    []string // locally modified: kept; a newer shipped version exists (copy in .shipped/)
	KeptUntracked   []string // in both places, no manifest entry, content differs: operator-owned, kept
	KeptLocal       []string // only local: untouched
	RemovedUpstream []string // tracked earlier, no longer shipped: kept
	Adopted         []string // no manifest entry but identical to the shipped version: recorded, nothing else changes
	Unchanged       []string // tracked and identical to the shipped version
	Errors          []string // per-skill failures ("name: reason"); the other skills are still processed

	shippedCopies int  // .shipped/<skill> copies written (or that a dry run would write)
	manifestDirty bool // the manifest would change
}

// Changed reports whether a run changed (or, in a dry run, would change) anything on disk.
func (r *Report) Changed() bool {
	return len(r.Added)+len(r.Updated) > 0 || r.shippedCopies > 0 || r.manifestDirty
}

// Summary is a one-line, content-free description for logs.
func (r *Report) Summary() string {
	f := func(label string, l []string) string {
		if len(l) == 0 {
			return fmt.Sprintf("%s=0", label)
		}
		return fmt.Sprintf("%s=%d[%s]", label, len(l), strings.Join(l, ","))
	}
	prefix := "skills sync"
	if r.DryRun {
		prefix += " (dry run)"
	}
	parts := []string{
		f("added", r.Added), f("updated", r.Updated), f("kept-modified", r.KeptModified),
		f("kept-untracked", r.KeptUntracked), f("kept-local", r.KeptLocal),
		f("removed-upstream", r.RemovedUpstream), f("adopted", r.Adopted), fmt.Sprintf("unchanged=%d", len(r.Unchanged)),
	}
	if len(r.Errors) > 0 {
		parts = append(parts, fmt.Sprintf("errors=%d[%s]", len(r.Errors), strings.Join(r.Errors, "; ")))
	}
	if !r.Changed() && len(r.Errors) == 0 {
		parts = append(parts, "nothing to do")
	}
	return prefix + ": " + strings.Join(parts, " ")
}

// manifest is the on-disk record of what earlier runs installed.
type manifest struct {
	Version int                      `json:"version"`
	Skills  map[string]manifestEntry `json:"skills"`
}

type manifestEntry struct {
	Hash         string `json:"hash"`
	ImageVersion string `json:"image_version"`
}

// Run synchronizes the live directory with the shipped one. A missing shipped directory is an error
// (callers decide whether that is worth reporting); a missing live directory is created.
func Run(o Options) (*Report, error) {
	rep := &Report{DryRun: o.DryRun}
	if o.Live == "" || o.Dist == "" {
		return nil, errors.New("skillsync: live and shipped directories are required")
	}
	if fi, err := os.Stat(o.Dist); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("skillsync: shipped directory %s is not usable", o.Dist)
	}
	if same, err := sameDir(o.Live, o.Dist); err == nil && same {
		return nil, fmt.Errorf("skillsync: live and shipped directory are the same (%s)", o.Live)
	}
	if !o.DryRun {
		if err := os.MkdirAll(o.Live, 0o755); err != nil {
			return nil, fmt.Errorf("skillsync: %w", err)
		}
		if err := cleanStale(o.Live); err != nil {
			return nil, err
		}
	}
	man, err := readManifest(o.Live)
	if err != nil {
		return nil, err
	}

	dist, err := listSkills(o.Dist)
	if err != nil {
		return nil, err
	}
	live, err := listSkills(o.Live)
	if err != nil && !(o.DryRun && errors.Is(err, fs.ErrNotExist)) {
		return nil, err
	}
	liveSet := map[string]bool{}
	for _, n := range live {
		liveSet[n] = true
	}
	distSet := map[string]bool{}

	fail := func(name string, err error) { rep.Errors = append(rep.Errors, name+": "+err.Error()) }

	for _, name := range dist {
		distSet[name] = true
		distDir := filepath.Join(o.Dist, name)
		distHash, err := hashTree(distDir, true)
		if err != nil {
			fail(name, err)
			continue
		}
		liveDir := filepath.Join(o.Live, name)
		entry, tracked := man.Skills[name]

		if !liveSet[name] {
			if !o.DryRun {
				if err := installNew(distDir, liveDir, o.Live, name); err != nil {
					fail(name, err)
					continue
				}
				man.Skills[name] = manifestEntry{Hash: distHash, ImageVersion: o.Version}
			}
			rep.Added = append(rep.Added, name)
			rep.manifestDirty = true
			continue
		}

		liveHash, err := hashTree(liveDir, false)
		if err != nil {
			fail(name, err)
			continue
		}
		switch {
		case liveHash == distHash:
			if tracked {
				rep.Unchanged = append(rep.Unchanged, name)
			} else {
				rep.Adopted = append(rep.Adopted, name)
			}
			// Adopt a copy identical to the shipped one; refresh a stale record (after an interrupted run).
			if !tracked || entry.Hash != distHash {
				if !o.DryRun {
					man.Skills[name] = manifestEntry{Hash: distHash, ImageVersion: o.Version}
				}
				rep.manifestDirty = true
			}
			if !o.DryRun {
				removeShippedCopy(o.Live, name)
			}
		case !tracked:
			rep.KeptUntracked = append(rep.KeptUntracked, name)
		case liveHash == entry.Hash:
			if !o.DryRun {
				if err := replace(distDir, liveDir, o.Live, name); err != nil {
					fail(name, err)
					continue
				}
				man.Skills[name] = manifestEntry{Hash: distHash, ImageVersion: o.Version}
				removeShippedCopy(o.Live, name)
			}
			rep.Updated = append(rep.Updated, name)
			rep.manifestDirty = true
		default:
			// Locally modified. Only a different shipped version than the one installed is "newer".
			rep.KeptModified = append(rep.KeptModified, name)
			if distHash != entry.Hash {
				sh := filepath.Join(o.Live, ShippedDirName, name)
				if h, herr := hashTree(sh, false); herr != nil || h != distHash {
					if !o.DryRun {
						if err := placeShippedCopy(distDir, o.Live, name); err != nil {
							fail(name, err)
							continue
						}
					}
					rep.shippedCopies++
				}
			}
		}
	}

	for _, name := range live {
		if distSet[name] {
			continue
		}
		if _, tracked := man.Skills[name]; tracked {
			rep.RemovedUpstream = append(rep.RemovedUpstream, name)
		} else {
			rep.KeptLocal = append(rep.KeptLocal, name)
		}
	}
	for _, l := range [][]string{rep.Added, rep.Updated, rep.KeptModified, rep.KeptUntracked, rep.KeptLocal, rep.RemovedUpstream, rep.Adopted, rep.Unchanged} {
		sort.Strings(l)
	}

	if rep.manifestDirty && !o.DryRun {
		man.Version = manifestVersion
		if err := writeManifest(o.Live, man); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// listSkills returns the names of the skill directories in dir: real directories (not links) that
// hold a SKILL.md and whose name does not start with a dot.
func listSkills(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("skillsync: %w", err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if fi, err := os.Lstat(filepath.Join(dir, e.Name(), "SKILL.md")); err == nil && fi.Mode().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// hashTree hashes a skill directory: relative paths, entry kinds, the executable bit and the content
// of regular files. Modes of directories, owners and times are not part of it. A link or special file
// inside the tree is hashed as such for the live copy (so it counts as a local modification) and is an
// error for the shipped copy (strict).
func hashTree(root string, strict bool) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			fmt.Fprintf(h, "d\x00%s\x00", rel)
		case fi.Mode().IsRegular():
			mode := 0o644
			if fi.Mode()&0o111 != 0 {
				mode = 0o755
			}
			fmt.Fprintf(h, "f\x00%s\x00%o\x00%d\x00", rel, mode, fi.Size())
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				return err
			}
		default:
			if strict {
				return fmt.Errorf("%s is not a regular file or directory", rel)
			}
			fmt.Fprintf(h, "x\x00%s\x00%o\x00", rel, fi.Mode().Type())
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyTree copies the shipped tree src to the new directory dst (regular files and directories only;
// modes normalized, independent of the umask).
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			if rel == "." {
				if err := os.MkdirAll(out, 0o755); err != nil {
					return err
				}
			} else if err := os.Mkdir(out, 0o755); err != nil {
				return err
			}
			return os.Chmod(out, 0o755)
		case fi.Mode().IsRegular():
			mode := os.FileMode(0o644)
			if fi.Mode()&0o111 != 0 {
				mode = 0o755
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, in)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			return os.Chmod(out, mode)
		}
		return fmt.Errorf("%s is not a regular file or directory", rel)
	})
}

// stage copies the shipped skill into a fresh temporary directory inside the live directory (same
// file system, so the later rename is atomic) and returns its path.
func stage(distDir, live, name string) (string, error) {
	work, err := ensureRealDir(filepath.Join(live, workDirName))
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(work, name+"-")
	if err != nil {
		return "", err
	}
	if err := copyTree(distDir, tmp); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return tmp, nil
}

// installNew adds a skill that does not exist locally: one rename of the finished copy.
func installNew(distDir, liveDir, live, name string) error {
	tmp, err := stage(distDir, live, name)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, liveDir); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	return nil
}

// replace swaps a finished copy in for an existing skill (see swapDirs) and removes the old one.
func replace(distDir, liveDir, live, name string) error {
	tmp, err := stage(distDir, live, name)
	if err != nil {
		return err
	}
	if err := swapDirs(tmp, liveDir, live, name); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	// tmp now holds the old version (after an exchange) or is gone (after a rename pair).
	_ = os.RemoveAll(tmp)
	return nil
}

// placeShippedCopy writes .shipped/<name> from the shipped skill, replacing an older copy.
func placeShippedCopy(distDir, live, name string) error {
	sdir, err := ensureRealDir(filepath.Join(live, ShippedDirName))
	if err != nil {
		return err
	}
	tmp, err := stage(distDir, live, name)
	if err != nil {
		return err
	}
	target := filepath.Join(sdir, name)
	if _, err := os.Lstat(target); err == nil {
		if err := swapDirs(tmp, target, live, name); err != nil {
			os.RemoveAll(tmp)
			return err
		}
		_ = os.RemoveAll(tmp)
		return nil
	}
	if err := os.Rename(tmp, target); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	return nil
}

// removeShippedCopy drops the side copy of a skill that now matches the shipped version. It is
// the sync's own file; failures are not worth failing the run.
func removeShippedCopy(live, name string) {
	_ = os.RemoveAll(filepath.Join(live, ShippedDirName, name))
	_ = os.Remove(filepath.Join(live, ShippedDirName)) // only if empty
}

// ensureRealDir creates dir (0755) if it is missing and returns it. A link or a file in its place is
// refused: the sync runs as root, and the live directory may be writable by the tool user (isolation
// check C5 degraded), so it must not follow a planted link out of the skills directory.
func ensureRealDir(dir string) (string, error) {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dir, 0o755); err != nil {
			return "", err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return "", err
		}
	case err != nil:
		return "", err
	case !fi.IsDir():
		return "", fmt.Errorf("%s is not a plain directory (link or file): refusing to write through it", dir)
	}
	return dir, nil
}

// cleanStale empties the work directory of an earlier run that was interrupted, and puts back a skill
// whose old copy was moved aside by a rename-pair swap that did not finish.
func cleanStale(live string) error {
	work := filepath.Join(live, workDirName)
	fi, err := os.Lstat(work)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("skillsync: %s is not a plain directory (link or file): refusing to write through it", work)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		p := filepath.Join(work, n)
		if strings.HasPrefix(n, oldPrefix) {
			// old-<name>-<random>: restore if the skill is missing, else drop.
			base := strings.TrimPrefix(n, oldPrefix)
			if i := strings.LastIndex(base, "-"); i > 0 {
				base = base[:i]
			}
			if _, err := os.Lstat(filepath.Join(live, base)); err != nil {
				if rerr := os.Rename(p, filepath.Join(live, base)); rerr == nil {
					continue
				}
			}
		}
		if err := os.RemoveAll(p); err != nil {
			log.Printf("[skills-sync] remove %s: %v", p, err)
		}
	}
	return nil
}

func readManifest(live string) (*manifest, error) {
	m := &manifest{Version: manifestVersion, Skills: map[string]manifestEntry{}}
	b, err := os.ReadFile(filepath.Join(live, ManifestName))
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("skillsync: read manifest: %w", err)
	}
	if err := json.Unmarshal(b, m); err != nil {
		// Do not guess: with an unreadable manifest every skill would look operator-owned or be
		// overwritten. Stop and let the operator look at it.
		return nil, fmt.Errorf("skillsync: manifest %s is not valid JSON (fix or remove it): %w", filepath.Join(live, ManifestName), err)
	}
	if m.Skills == nil {
		m.Skills = map[string]manifestEntry{}
	}
	return m, nil
}

// writeManifest replaces the manifest atomically (temporary file in the same directory, then rename).
func writeManifest(live string, m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	work, err := ensureRealDir(filepath.Join(live, workDirName))
	if err != nil {
		return fmt.Errorf("skillsync: write manifest: %w", err)
	}
	f, err := os.CreateTemp(work, "manifest-")
	if err != nil {
		return fmt.Errorf("skillsync: write manifest: %w", err)
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o644)
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(live, ManifestName))
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("skillsync: write manifest: %w", err)
	}
	return nil
}

func sameDir(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}
