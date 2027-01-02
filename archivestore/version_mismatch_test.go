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
	"testing"
)

func TestS3UploadRejectsMismatchedVersionID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headVer string
		getVer  string
	}{
		{name: "HeadObject mismatch", headVer: "v2", getVer: "v1"},
		{name: "GetObject mismatch", headVer: "v1", getVer: "v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x44}, 64)
			sum := sha256.Sum256(payload)
			checksum := hex.EncodeToString(sum[:])

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPut:
					w.Header().Set("ETag", `"e1"`)
					w.Header().Set("x-amz-version-id", "v1")
					w.WriteHeader(http.StatusOK)
				case http.MethodHead:
					w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
					w.Header().Set("ETag", `"e1"`)
					w.Header().Set("x-amz-version-id", tc.headVer)
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				case http.MethodGet:
					w.Header().Set("ETag", `"e1"`)
					w.Header().Set("x-amz-version-id", tc.getVer)
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
					w.Header().Set("Content-Range", "bytes 0-63/64")
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(payload)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer srv.Close()

			store := testRangeStore(t, srv.URL)
			src := filepath.Join(t.TempDir(), "archive.tar.zst")
			if err := os.WriteFile(src, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := store.Upload(context.Background(), store.URI(1, 2, checksum), src, checksum); err == nil {
				t.Fatalf("expected Upload to reject %s", tc.name)
			}
		})
	}
}
