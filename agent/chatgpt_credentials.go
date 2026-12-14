package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/db"
)

// Only the encrypted snapshot survives a restart. Codex writes auth.json,
// lock files and diagnostic logs inside its private tmpfs home.
type codexCredentials struct {
	home, snapshot string
	last           [sha256.Size]byte
}

func restoreCodexCredentials(dir string) (*codexCredentials, error) {
	home, err := newCodexHome()
	if err != nil {
		return nil, err
	}
	s := &codexCredentials{home: home, snapshot: filepath.Join(dir, "auth.enc")}
	if err := s.restore(dir); err != nil {
		_ = os.RemoveAll(home)
		return nil, err
	}
	return s, nil
}

func (s *codexCredentials) restore(dir string) error {
	legacy := filepath.Join(dir, "auth.json")
	raw, err := db.ReadCodexAuth(s.snapshot)
	if errors.Is(err, os.ErrNotExist) {
		raw, err = os.ReadFile(legacy)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			if err := s.persist(raw); err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	}
	// A crash can leave both files. Never silently discard a different login.
	if old, err := os.ReadFile(legacy); err == nil {
		if sha256.Sum256(old) != sha256.Sum256(raw) {
			if err := db.ArchiveCodexConflict(dir, old); err != nil {
				return err
			}
		}
		if err := os.Remove(legacy); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if conflict, err := db.HasCodexConflict(dir); err != nil {
		return err
	} else if conflict {
		return errors.New("conflicting Codex credentials: resolve the encrypted auth.conflict-*.enc files before reconnecting")
	}
	if raw == nil {
		return nil
	}
	s.last = sha256.Sum256(raw)
	return os.WriteFile(filepath.Join(s.home, "auth.json"), raw, 0600)
}

func (s *codexCredentials) sync() error {
	raw, err := os.ReadFile(filepath.Join(s.home, "auth.json"))
	if errors.Is(err, os.ErrNotExist) {
		if s.last == ([sha256.Size]byte{}) {
			return nil
		}
		if err := db.RemoveCodexAuth(s.snapshot); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.last = [sha256.Size]byte{}
		return nil
	}
	if err != nil {
		return err
	}
	return s.persist(raw)
}

func (s *codexCredentials) persist(raw []byte) error {
	hash := sha256.Sum256(raw)
	if hash == s.last {
		return nil
	}
	if !json.Valid(raw) {
		return errors.New("invalid Codex credential file")
	}
	if err := db.WriteCodexAuth(s.snapshot, raw); err != nil {
		return err
	}
	s.last = hash
	return nil
}
