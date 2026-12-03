package cadstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

func TestStoreContentAndRejectsTraversal(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	content := []byte("AC1032sample drawing")
	stored, err := store.Save(context.Background(), bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}

	file, err := store.Open(stored.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	got, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("stored content differs: got %q", got)
	}
	if stored.Size != int64(len(content)) {
		t.Fatalf("stored size=%d", stored.Size)
	}
	if _, err := store.Open("../outside"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("path-like content ID must be rejected, got %v", err)
	}
}

func TestStoreRejectsOversizedContent(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Save(context.Background(), bytes.NewReader([]byte("12345")), 4)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected size error, got %v", err)
	}
}

func TestStoreHonorsCancellation(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = store.Save(ctx, bytes.NewReader([]byte("content")), 100)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation error, got %v", err)
	}
}
