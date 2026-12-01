//go:build unix

package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// caKeyName is the file go-mitmproxy keeps the CA private key (and its
// certificate) in, under CaRootPath.
const caKeyName = "mitmproxy-ca.pem"

// RestrictCAKey sets the MITM CA private key root/dirs.../mitmproxy-ca.pem to
// 0600. The server runs as root, so a path-based chmod would follow a symlink in
// any component, or change the inode a hard link shares with a file elsewhere.
// Here every step stays under root and is checked on what was opened:
//   - each directory of dirs must be a real directory, not a symlink, and the one
//     opened must be the one checked;
//   - the key must be a regular file with a single link, and the descriptor opened
//     must be the file checked;
//   - the mode is changed through that descriptor, never by path.
//
// os.Root resolves a symlink itself as long as it stays under the root (a
// caller's O_NOFOLLOW does not stop it), hence the Lstat and os.SameFile checks:
// a swap between the check and the open is refused. A missing directory or key
// returns an error that wraps fs.ErrNotExist, for the caller to decide.
func RestrictCAKey(root *os.Root, dirs ...string) error {
	r := root
	for i, d := range dirs {
		sub, err := openRealDir(r, d, filepath.Join(dirs[:i+1]...))
		if err != nil {
			return err
		}
		defer sub.Close()
		r = sub
	}
	name := filepath.Join(filepath.Join(dirs...), caKeyName)
	want, err := r.Lstat(caKeyName)
	if err != nil {
		return err
	}
	if !want.Mode().IsRegular() {
		return fmt.Errorf("CA key %s is not a regular file (%s)", name, want.Mode().Type())
	}
	// O_NONBLOCK: should a FIFO replace the key after the Lstat, the open does not
	// wait for a writer; the Stat below refuses it.
	f, err := r.OpenFile(caKeyName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("CA key %s changed while it was opened", name)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("CA key %s is not a regular file (%s)", name, fi.Mode().Type())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("CA key %s: no link count", name)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("CA key %s has %d links: a hard link shares its mode with another file", name, st.Nlink)
	}
	return f.Chmod(0o600)
}

// openRealDir opens parent/name as a root, provided name is a directory and not
// a symlink, and the directory opened is the one checked.
func openRealDir(parent *os.Root, name, shown string) (*os.Root, error) {
	want, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", shown, want.Mode().Type())
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(want, got) {
		sub.Close()
		return nil, fmt.Errorf("%s changed while it was opened", shown)
	}
	return sub, nil
}

// restrictCAKey restricts the CA key under the traffic directory dir.
func restrictCAKey(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return RestrictCAKey(root, "_ca")
}
