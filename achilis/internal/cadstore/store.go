package cadstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	ErrTooLarge  = errors.New("CAD file exceeds size limit")
	ErrInvalidID = errors.New("invalid content hash")
)

type StoredFile struct {
	SHA256 string
	Size   int64
}

type Store struct {
	root string
}

func New(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("CAD file store directory is required")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve CAD file store directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return nil, fmt.Errorf("create CAD file store directory: %w", err)
	}
	if err := os.Chmod(absolute, 0o700); err != nil {
		return nil, fmt.Errorf("secure CAD file store directory: %w", err)
	}
	return &Store{root: absolute}, nil
}

func (s *Store) Save(ctx context.Context, source io.Reader, maxSize int64) (StoredFile, error) {
	if maxSize < 1 {
		return StoredFile{}, errors.New("CAD file size limit must be positive")
	}
	temp, err := os.CreateTemp(s.root, ".upload-*")
	if err != nil {
		return StoredFile{}, fmt.Errorf("create temporary CAD file: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(temp, hasher), io.LimitReader(contextReader{ctx: ctx, reader: source}, maxSize+1))
	if err != nil {
		_ = temp.Close()
		return StoredFile{}, fmt.Errorf("write CAD file: %w", err)
	}
	if size > maxSize {
		_ = temp.Close()
		return StoredFile{}, ErrTooLarge
	}
	if size == 0 {
		_ = temp.Close()
		return StoredFile{}, errors.New("CAD file is empty")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return StoredFile{}, fmt.Errorf("sync CAD file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return StoredFile{}, fmt.Errorf("close CAD file: %w", err)
	}

	hash := hex.EncodeToString(hasher.Sum(nil))
	directory := filepath.Join(s.root, hash[:2])
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return StoredFile{}, fmt.Errorf("create CAD content directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return StoredFile{}, fmt.Errorf("secure CAD content directory: %w", err)
	}
	target := filepath.Join(directory, hash)
	if err := os.Link(tempPath, target); err != nil && !errors.Is(err, os.ErrExist) {
		return StoredFile{}, fmt.Errorf("store CAD content: %w", err)
	}
	return StoredFile{SHA256: hash, Size: size}, nil
}

func (s *Store) Open(hash string) (*os.File, error) {
	if !validHash(hash) {
		return nil, ErrInvalidID
	}
	file, err := os.Open(filepath.Join(s.root, hash[:2], hash))
	if err != nil {
		return nil, fmt.Errorf("open CAD content: %w", err)
	}
	return file, nil
}

func validHash(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}
