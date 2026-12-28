package archivestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestS3UploadVerifiesUploadedVersionID(t *testing.T) {
	uploaded := bytes.Repeat([]byte{0x11}, 128)
	otherVersion := bytes.Repeat([]byte{0x99}, 128)
	sum := sha256.Sum256(uploaded)
	checksum := hex.EncodeToString(sum[:])

	var mu sync.Mutex
	var headVersionID, getVersionID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		vid := r.URL.Query().Get("versionId")
		switch r.Method {
		case http.MethodPut:
			w.Header().Set("ETag", `"v1-etag"`)
			w.Header().Set("x-amz-version-id", "v1")
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			headVersionID = vid
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.Header().Set("ETag", `"etag-for-`+vid+`"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(uploaded)))
		case http.MethodGet:
			getVersionID = vid
			data := otherVersion
			etag := `"etag-for-` + vid + `"`
			if vid == "v1" {
				data = uploaded
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("Content-Range", "bytes 0-127/128")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	store := testRangeStore(t, srv.URL)
	src := filepath.Join(t.TempDir(), "archive.tar.zst")
	if err := os.WriteFile(src, uploaded, 0o600); err != nil {
		t.Fatal(err)
	}
	uri := store.URI(1, 2, checksum)
	err := store.Upload(context.Background(), uri, src, checksum)
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		t.Fatalf("Upload failed (head versionId=%q, get versionId=%q): %v", headVersionID, getVersionID, err)
	}
	if headVersionID != "v1" || getVersionID != "v1" {
		t.Fatalf("readback versionId head=%q get=%q, want v1", headVersionID, getVersionID)
	}
}
