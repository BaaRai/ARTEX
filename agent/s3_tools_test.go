package agent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type memS3Client struct {
	files map[string][]byte
}

func (m *memS3Client) List(_ context.Context, _ string) ([]S3Entry, error) {
	out := make([]S3Entry, 0, len(m.files))
	for k, v := range m.files {
		out = append(out, S3Entry{Name: filepath.Base(k), Path: k, Size: int64(len(v))})
	}
	return out, nil
}

func (m *memS3Client) Read(_ context.Context, rel string) (S3ReadResult, error) {
	b := m.files[rel]
	return S3ReadResult{Path: rel, Content: string(b), Size: int64(len(b))}, nil
}

func (m *memS3Client) UploadStream(_ context.Context, rel string, r io.Reader) (int64, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	m.files[rel] = b
	return int64(len(b)), nil
}

func (m *memS3Client) DownloadTo(_ context.Context, rel string, w io.Writer) (int64, error) {
	n, err := w.Write(m.files[rel])
	return int64(n), err
}

func (m *memS3Client) Delete(_ context.Context, rel string, _ bool) error {
	delete(m.files, rel)
	return nil
}

func TestS3AgentToolsRoundTrip(t *testing.T) {
	mem := &memS3Client{files: map[string][]byte{}}
	SetGlobalS3Client(func(context.Context) (S3Client, error) { return mem, nil })
	t.Cleanup(func() { SetGlobalS3Client(nil) })

	workDir := t.TempDir()
	ts := NewToolSet(nil, "worker")
	ts.workBase = workDir

	// 1. Inline upload via s3_upload
	in, _ := json.Marshal(map[string]any{"s3_path": "exfil/creds.txt", "content": "admin:secret"})
	if _, err := ts.s3Upload().Call(context.Background(), in, nil); err != nil {
		t.Fatalf("s3_upload inline: %v", err)
	}
	if string(mem.files["exfil/creds.txt"]) != "admin:secret" {
		t.Fatalf("unexpected uploaded content: %q", mem.files["exfil/creds.txt"])
	}

	// 2. Download via s3_download into workspace
	dlIn, _ := json.Marshal(map[string]any{"s3_path": "exfil/creds.txt", "local_path": "sub/out.txt"})
	if _, err := ts.s3Download().Call(context.Background(), dlIn, nil); err != nil {
		t.Fatalf("s3_download: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(workDir, "sub", "out.txt"))
	if err != nil || string(got) != "admin:secret" {
		t.Fatalf("downloaded file mismatch: %q (%v)", got, err)
	}

	// 3. Path traversal outside workBase must be rejected
	badIn, _ := json.Marshal(map[string]any{"s3_path": "exfil/creds.txt", "local_path": "../escape.txt"})
	if _, err := ts.s3Download().Call(context.Background(), badIn, nil); err == nil {
		t.Fatalf("expected path traversal local_path to fail")
	}

	// 4. Delete via s3_delete
	delIn, _ := json.Marshal(map[string]any{"s3_path": "exfil/creds.txt"})
	if _, err := ts.s3Delete().Call(context.Background(), delIn, nil); err != nil {
		t.Fatalf("s3_delete: %v", err)
	}
	if _, exists := mem.files["exfil/creds.txt"]; exists {
		t.Fatalf("expected exfil/creds.txt to be deleted")
	}
}
