package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// S3Entry describes one decrypted folder or file in S3 Storage.
type S3Entry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime,omitempty"`
}

// S3ReadResult is the on-demand decrypted text read response from S3 Storage.
type S3ReadResult struct {
	Path     string `json:"path"`
	Content  string `json:"content,omitempty"`
	Size     int64  `json:"size"`
	Binary   bool   `json:"binary,omitempty"`
	TooLarge bool   `json:"too_large,omitempty"`
}

// S3Client is implemented by the server's live S3 Storage + rclone crypt layer.
type S3Client interface {
	List(ctx context.Context, relPath string) ([]S3Entry, error)
	Read(ctx context.Context, relPath string) (S3ReadResult, error)
	UploadStream(ctx context.Context, relPath string, r io.Reader) (int64, error)
	DownloadTo(ctx context.Context, relPath string, w io.Writer) (int64, error)
	Delete(ctx context.Context, relPath string, isDir bool) error
}

var (
	globalS3Mu          sync.RWMutex
	globalS3ClientFn    func(ctx context.Context) (S3Client, error)
	globalS3HelperAPI   string
	globalS3HelperToken string
)

// SetGlobalS3Client wires the live S3 Storage provider into all agent tool sets.
func SetGlobalS3Client(fn func(ctx context.Context) (S3Client, error)) {
	globalS3Mu.Lock()
	globalS3ClientFn = fn
	globalS3Mu.Unlock()
}

// SetGlobalS3Helper configures the loopback API URL and ephemeral bearer token
// injected into worker/planner Bash environments for the `artex-s3` CLI helper.
func SetGlobalS3Helper(apiURL, token string) {
	globalS3Mu.Lock()
	globalS3HelperAPI = apiURL
	globalS3HelperToken = token
	globalS3Mu.Unlock()
}

const (
	// ExecS3APIEnv and ExecS3TokenEnv are passed to agent Bash shells so the
	// loopback `artex-s3` CLI helper can stream uploads/downloads without
	// exposing real S3 or rclone crypt credentials to agent processes.
	ExecS3APIEnv   = "ARTEX_S3_API"
	ExecS3TokenEnv = "ARTEX_S3_TOKEN"
)

func s3HelperEnv() []string {
	globalS3Mu.RLock()
	apiURL, tok := globalS3HelperAPI, globalS3HelperToken
	globalS3Mu.RUnlock()
	if apiURL == "" || tok == "" {
		return nil
	}
	return []string{
		ExecS3APIEnv + "=" + apiURL,
		ExecS3TokenEnv + "=" + tok,
	}
}

func resolveS3Client(ctx context.Context) (S3Client, error) {
	globalS3Mu.RLock()
	fn := globalS3ClientFn
	globalS3Mu.RUnlock()
	if fn == nil {
		return nil, errors.New("S3 storage is not configured")
	}
	return fn(ctx)
}

// resolveAgentLocalPath resolves a local file path inside workBase (or the
// current working directory when workBase is empty) while preventing traversal
// outside workBase.
func (t *ToolSet) resolveAgentLocalPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("local_path is required")
	}
	if t.workBase == "" {
		return filepath.Clean(p), nil
	}
	base, err := filepath.Abs(t.workBase)
	if err != nil {
		return "", err
	}
	var candidate string
	if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Join(base, filepath.Clean(p))
	}
	rel, err := filepath.Rel(base, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("local_path must stay inside the workspace directory")
	}
	return candidate, nil
}

func (t *ToolSet) s3List() actool.CoreTool {
	return readTool("s3_list",
		"List folders and files in the configured S3 Storage bucket (decrypted live when rclone crypt is enabled; downloads nothing). Use this just like browsing the workspace. For recursive TSV listings, existence checks, or bulk directory sync with resume/retries/verification, run `artex-s3 --help` in Bash (`ARTEX_S3_API`/`ARTEX_S3_TOKEN` are pre-injected).",
		obj(map[string]any{
			"path": str("optional folder path inside the S3 bucket (omit or empty for root)"),
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(raw, &a)
			cli, err := resolveS3Client(ctx)
			if err != nil {
				return jsonResult(map[string]any{"configured": false, "error": err.Error()})
			}
			entries, err := cli.List(ctx, a.Path)
			if err != nil {
				return actool.Result{}, err
			}
			return jsonResult(map[string]any{"path": strings.Trim(strings.TrimSpace(a.Path), "/"), "count": len(entries), "entries": entries})
		},
	)
}

func (t *ToolSet) s3Read() actool.CoreTool {
	return readTool("s3_read",
		"Read and decrypt a single text file (up to 2 MiB) directly from S3 Storage on demand without syncing the bucket.",
		obj(map[string]any{
			"path": str("file path inside the S3 bucket (decrypted logical path)"),
		}, "path"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Result{}, err
			}
			cli, err := resolveS3Client(ctx)
			if err != nil {
				return jsonResult(map[string]any{"configured": false, "error": err.Error()})
			}
			res, err := cli.Read(ctx, a.Path)
			if err != nil {
				return actool.Result{}, err
			}
			return jsonResult(res)
		},
	)
}

func (t *ToolSet) s3Upload() actool.CoreTool {
	return writeTool("s3_upload",
		"Upload a local workspace file or inline text directly to S3 Storage (encrypted on the fly with rclone crypt if enabled, using streaming S3 Multipart Upload for large files). For streaming target commands without local disk usage (`cmd | artex-s3 put <s3_path>`), parallel resumable directory trees (`artex-s3 sync <local_dir> <s3_prefix> --skip-existing --verify --concurrency 4`), or bundling folders with many small files into a single streaming archive (`artex-s3 pack <local_dir> <s3_path.tar> --verify` — 10x+ faster over WAN/VPN than individual PUTs), use `artex-s3` in Bash.",
		obj(map[string]any{
			"s3_path":    str("destination path in S3 Storage (e.g. 'exfil/host1/dump.txt')"),
			"local_path": str("optional local file path inside the workspace to stream-upload to S3"),
			"content":    str("optional inline UTF-8 text content to upload directly (used when local_path is omitted)"),
		}, "s3_path"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				S3Path    string `json:"s3_path"`
				LocalPath string `json:"local_path"`
				Content   string `json:"content"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Result{}, err
			}
			cli, err := resolveS3Client(ctx)
			if err != nil {
				return jsonResult(map[string]any{"configured": false, "error": err.Error()})
			}
			var reader io.Reader
			var closer io.Closer
			if strings.TrimSpace(a.LocalPath) != "" {
				abs, err := t.resolveAgentLocalPath(a.LocalPath)
				if err != nil {
					return actool.Result{}, err
				}
				f, err := os.Open(abs)
				if err != nil {
					return actool.Result{}, fmt.Errorf("open local_path: %w", err)
				}
				reader = f
				closer = f
			} else {
				reader = strings.NewReader(a.Content)
			}
			if closer != nil {
				defer closer.Close()
			}
			n, err := cli.UploadStream(ctx, a.S3Path, reader)
			if err != nil {
				return actool.Result{}, err
			}
			return jsonResult(map[string]any{"ok": true, "s3_path": a.S3Path, "bytes_uploaded": n})
		},
	)
}

func (t *ToolSet) s3Download() actool.CoreTool {
	return writeTool("s3_download",
		"Download and decrypt a single file on demand from S3 Storage to a local workspace path.",
		obj(map[string]any{
			"s3_path":    str("source file path in S3 Storage (decrypted logical path)"),
			"local_path": str("destination file path inside the workspace"),
		}, "s3_path", "local_path"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				S3Path    string `json:"s3_path"`
				LocalPath string `json:"local_path"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Result{}, err
			}
			cli, err := resolveS3Client(ctx)
			if err != nil {
				return jsonResult(map[string]any{"configured": false, "error": err.Error()})
			}
			abs, err := t.resolveAgentLocalPath(a.LocalPath)
			if err != nil {
				return actool.Result{}, err
			}
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				return actool.Result{}, err
			}
			f, err := os.Create(abs)
			if err != nil {
				return actool.Result{}, err
			}
			n, err := cli.DownloadTo(ctx, a.S3Path, f)
			closeErr := f.Close()
			if err != nil {
				_ = os.Remove(abs)
				return actool.Result{}, err
			}
			if closeErr != nil {
				return actool.Result{}, closeErr
			}
			return jsonResult(map[string]any{"ok": true, "s3_path": a.S3Path, "local_path": abs, "bytes": n})
		},
	)
}

func (t *ToolSet) s3Delete() actool.CoreTool {
	return writeTool("s3_delete",
		"Delete a file or directory prefix from S3 Storage.",
		obj(map[string]any{
			"s3_path": str("path in S3 Storage to delete"),
			"dir":     map[string]any{"type": "boolean", "description": "set true to delete all objects under this folder prefix"},
		}, "s3_path"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				S3Path string `json:"s3_path"`
				Dir    bool   `json:"dir"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Result{}, err
			}
			cli, err := resolveS3Client(ctx)
			if err != nil {
				return jsonResult(map[string]any{"configured": false, "error": err.Error()})
			}
			if err := cli.Delete(ctx, a.S3Path, a.Dir); err != nil {
				return actool.Result{}, err
			}
			return jsonResult(map[string]any{"ok": true, "s3_path": a.S3Path})
		},
	)
}
