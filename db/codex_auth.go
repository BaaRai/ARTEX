package db

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Serialize reads, refreshes and logout with in-process key rotation. As with
// the database, stop other ARTEX processes before running the rotation CLI.
var codexAuthMu sync.Mutex

func isCodexConflict(name string) bool {
	return strings.HasPrefix(name, "auth.conflict-") && strings.HasSuffix(name, ".enc")
}

func HasCodexConflict(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if isCodexConflict(entry.Name()) {
			return true, nil
		}
	}
	return false, nil
}

func ArchiveCodexConflict(dir string, raw []byte) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	return WriteCodexAuth(filepath.Join(dir, fmt.Sprintf("auth.conflict-%x.enc", id)), raw)
}

func WriteCodexAuth(path string, raw []byte) error {
	codexAuthMu.Lock()
	defer codexAuthMu.Unlock()
	if len(raw) == 0 {
		return errors.New("empty Codex credentials")
	}
	sealed, err := SealCodexAuth(string(raw))
	if err != nil {
		return err
	}
	return writeCodexCiphertext(path, sealed)
}

func RemoveCodexAuth(path string) error {
	codexAuthMu.Lock()
	defer codexAuthMu.Unlock()
	return os.Remove(path)
}

func writeCodexCiphertext(path, sealed string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".auth-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(sealed)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func ReadCodexAuth(path string) ([]byte, error) {
	codexAuthMu.Lock()
	defer codexAuthMu.Unlock()
	_, plain, err := readCodexSnapshot(path, activeSecretBox.Load())
	return []byte(plain), err
}

// Bind a staged replacement to the exact ciphertext it replaces, so that a
// later token refresh or logout cannot accidentally resurrect an old login.
func codexStagePath(path string, raw []byte) string {
	return fmt.Sprintf("%s.next-%x", path, sha256.Sum256(raw))
}

func readCodexSnapshot(path string, box *secretBox) ([]byte, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	if box == nil {
		return nil, "", errNoSecretKey
	}
	plain, err := box.decrypt(codexAAD, string(raw))
	if err == nil {
		return raw, plain, nil
	}
	// Recovery after SQL committed but publication was interrupted.
	stage := codexStagePath(path, raw)
	next, readErr := os.ReadFile(stage)
	if readErr != nil {
		return nil, "", err
	}
	plain, err = box.decrypt(codexAAD, string(next))
	if err != nil {
		return nil, "", err
	}
	if err := os.Rename(stage, path); err != nil {
		return nil, "", err
	}
	return next, plain, nil
}

type codexReplacement struct{ stage, path string }

func stageCodexRotation(oldBox, newBox *secretBox) ([]codexReplacement, error) {
	dir := strings.TrimSpace(os.Getenv("ARTEX_CHATGPT_CREDENTIAL_DIR"))
	if dir == "" {
		return nil, nil
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("Codex credential directory must be absolute")
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pending []codexReplacement
	for _, entry := range entries {
		if entry.Name() != "auth.enc" && !isCodexConflict(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, plain, err := readCodexSnapshot(path, oldBox)
		if err != nil {
			return pending, err
		}
		sealed, err := newBox.encrypt(codexAAD, plain)
		if err != nil {
			return pending, err
		}
		stage := codexStagePath(path, raw)
		if err := writeCodexCiphertext(stage, sealed); err != nil {
			return pending, err
		}
		pending = append(pending, codexReplacement{stage, path})
	}
	return pending, nil
}
