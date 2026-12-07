package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const maxBulkTransferItems = 500

type transferToS3Request struct {
	Paths      []string `json:"paths"`
	DestPrefix string   `json:"dest_prefix"`
}

type transferToWorkspaceItem struct {
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
}

type transferToWorkspaceRequest struct {
	Items   []transferToWorkspaceItem `json:"items"`
	DestDir string                    `json:"dest_dir"`
}

// POST /api/s3/transfer/to-s3 — streams selected Workspace files and folders
// recursively to S3 Storage (encrypted on the fly with rclone crypt if enabled,
// and routed through Tor when tor_for_uploads is enabled).
func (s *Server) s3TransferToS3(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, http.StatusServiceUnavailable, "workspace unavailable")
		return
	}
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req transferToS3Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, "at least one path is required")
		return
	}
	if len(req.Paths) > maxBulkTransferItems {
		writeErr(w, http.StatusBadRequest, "too many items selected")
		return
	}
	destPrefix, err := sanitizeS3RelPath(req.DestPrefix)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid destination prefix: "+err.Error())
		return
	}

	realRoot, err := resolveRealRoot(s.m.dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer root.Close()

	var filesTransferred int
	var bytesTransferred int64
	var errs []string

	uploadLocalFile := func(localRel, s3Rel string) {
		abs := filepath.Join(realRoot, filepath.FromSlash(localRel))
		if workspacePathDenied(realRoot, abs) {
			errs = append(errs, localRel+": denied path")
			return
		}
		info, err := root.Lstat(localRel)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return
		}
		f, err := root.Open(localRel)
		if err != nil {
			errs = append(errs, localRel+": "+err.Error())
			return
		}
		n, upErr := rt.UploadStream(r.Context(), s3Rel, f)
		_ = f.Close()
		if upErr != nil {
			errs = append(errs, localRel+": "+upErr.Error())
			return
		}
		filesTransferred++
		bytesTransferred += n
	}

	var walkLocalDir func(localDir, s3Dir string)
	walkLocalDir = func(localDir, s3Dir string) {
		if r.Context().Err() != nil {
			return
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(localDir))
		if workspacePathDenied(realRoot, abs) {
			return
		}
		info, err := root.Lstat(localDir)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return
		}
		d, err := root.Open(localDir)
		if err != nil {
			errs = append(errs, localDir+": "+err.Error())
			return
		}
		ents, err := d.ReadDir(-1)
		_ = d.Close()
		if err != nil {
			errs = append(errs, localDir+": "+err.Error())
			return
		}
		for _, e := range ents {
			if r.Context().Err() != nil {
				return
			}
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			childLocal := localDir + "/" + e.Name()
			childS3 := s3Dir + "/" + e.Name()
			if e.IsDir() {
				walkLocalDir(childLocal, childS3)
			} else if e.Type().IsRegular() {
				uploadLocalFile(childLocal, childS3)
			}
		}
	}

	for _, raw := range req.Paths {
		rel, err := sanitizeS3RelPath(raw)
		if err != nil || rel == "" {
			errs = append(errs, raw+": invalid path")
			continue
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(rel))
		if workspacePathDenied(realRoot, abs) {
			errs = append(errs, rel+": denied path")
			continue
		}
		info, err := root.Lstat(rel)
		if err != nil {
			errs = append(errs, rel+": "+err.Error())
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, rel+": symlinks are not transferred")
			continue
		}
		base := path.Base(rel)
		targetS3 := base
		if destPrefix != "" {
			targetS3 = destPrefix + "/" + base
		}
		if info.IsDir() {
			walkLocalDir(rel, targetS3)
		} else if info.Mode().IsRegular() {
			uploadLocalFile(rel, targetS3)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                len(errs) == 0,
		"files_transferred": filesTransferred,
		"bytes_transferred": bytesTransferred,
		"errors":            errs,
	})
}

// POST /api/s3/transfer/to-workspace — streams selected S3 files and folders
// recursively into Workspace (decrypted on the fly with rclone crypt if enabled,
// and routed through Tor when tor_for_downloads is enabled).
func (s *Server) s3TransferToWorkspace(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, http.StatusServiceUnavailable, "workspace unavailable")
		return
	}
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req transferToWorkspaceRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Items) == 0 {
		writeErr(w, http.StatusBadRequest, "at least one item is required")
		return
	}
	if len(req.Items) > maxBulkTransferItems {
		writeErr(w, http.StatusBadRequest, "too many items selected")
		return
	}
	destDir, err := sanitizeS3RelPath(req.DestDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid destination directory: "+err.Error())
		return
	}

	realRoot, err := resolveRealRoot(s.m.dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if destDir != "" {
		if workspacePathDenied(realRoot, filepath.Join(realRoot, filepath.FromSlash(destDir))) {
			writeErr(w, http.StatusForbidden, "destination path is denied")
			return
		}
	}

	var filesTransferred int
	var bytesTransferred int64
	var errs []string

	writeDecryptedFile := func(ctx context.Context, s3Key, localRel string) error {
		localRel, err := sanitizeS3RelPath(localRel)
		if err != nil || localRel == "" {
			return errors.New("invalid local destination path")
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(localRel))
		if workspacePathDenied(realRoot, abs) {
			return errors.New("destination path is denied")
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			return err
		}
		obj, err := rt.client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(s3Key),
		})
		if err != nil {
			return fmt.Errorf("S3 download failed: %w", err)
		}
		defer obj.Body.Close()

		var reader io.Reader = obj.Body
		if rt.cipher != nil {
			dec, err := rt.cipher.DecryptReader(obj.Body)
			if err != nil {
				return fmt.Errorf("rclone decrypt failed: %w", err)
			}
			reader = dec
		}
		f, err := os.Create(abs)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(f, reader)
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(abs)
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		filesTransferred++
		bytesTransferred += n
		return nil
	}

	for _, item := range req.Items {
		rel, err := sanitizeS3RelPath(item.Path)
		if err != nil || rel == "" {
			errs = append(errs, item.Path+": invalid path")
			continue
		}
		base := path.Base(rel)
		if !item.Dir {
			key, err := rt.buildKey(rel, false)
			if err != nil {
				errs = append(errs, rel+": "+err.Error())
				continue
			}
			localRel := base
			if destDir != "" {
				localRel = destDir + "/" + base
			}
			if err := writeDecryptedFile(r.Context(), key, localRel); err != nil {
				errs = append(errs, rel+": "+err.Error())
			}
			continue
		}

		// Directory transfer: list all objects recursively under the encrypted S3 prefix.
		prefix, err := rt.buildKey(rel, true)
		if err != nil {
			errs = append(errs, rel+": "+err.Error())
			continue
		}
		var token *string
		for {
			out, err := rt.client.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
				Bucket:            aws.String(rt.cfg.Bucket),
				Prefix:            aws.String(prefix),
				MaxKeys:           aws.Int32(1000),
				ContinuationToken: token,
			})
			if err != nil {
				errs = append(errs, rel+": "+err.Error())
				break
			}
			for _, obj := range out.Contents {
				rawKey := aws.ToString(obj.Key)
				subEnc := strings.TrimPrefix(rawKey, prefix)
				if subEnc == "" || strings.HasSuffix(subEnc, "/") {
					continue
				}
				// Decrypt each path segment below the selected folder.
				segs := strings.Split(subEnc, "/")
				decSegs := make([]string, len(segs))
				for i, seg := range segs {
					dec := seg
					if rt.cipher != nil {
						var decErr error
						if i == len(segs)-1 {
							dec, decErr = rt.cipher.DecryptFileSegment(seg)
						} else {
							dec, decErr = rt.cipher.DecryptDirSegment(seg)
						}
						if decErr != nil || dec == "" {
							dec = seg
						}
					}
					decSegs[i] = dec
				}
				localRel := base + "/" + strings.Join(decSegs, "/")
				if destDir != "" {
					localRel = destDir + "/" + localRel
				}
				if err := writeDecryptedFile(r.Context(), rawKey, localRel); err != nil {
					errs = append(errs, localRel+": "+err.Error())
				}
			}
			if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
				break
			}
			token = out.NextContinuationToken
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                len(errs) == 0,
		"files_transferred": filesTransferred,
		"bytes_transferred": bytesTransferred,
		"errors":            errs,
	})
}
