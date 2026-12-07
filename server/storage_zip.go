package server

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	maxZipFiles = 10_000
	maxZipBytes = 2 << 30 // 2 GiB uncompressed safety cap
)

type workspaceZipRequest struct {
	Paths []string `json:"paths"`
}

type s3ZipRequest struct {
	Items []transferToWorkspaceItem `json:"items"`
}

func cleanZipEntryPath(p string) string {
	p = strings.TrimLeft(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	if p == "" || p == "." || strings.HasPrefix(p, "../") {
		return ""
	}
	return p
}

// POST /api/workspace/download-zip — zips selected Workspace files and folders
// recursively under os.Root confinement (skipping symlinks and denied paths)
// and streams the .zip archive directly to the client.
func (s *Server) wsDownloadZip(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.dir == "" {
		writeErr(w, http.StatusServiceUnavailable, "workspace unavailable")
		return
	}
	var req workspaceZipRequest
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

	// Validate requested paths before sending response headers.
	validPaths := make([]string, 0, len(req.Paths))
	for _, raw := range req.Paths {
		rel, err := sanitizeS3RelPath(raw)
		if err != nil || rel == "" {
			writeErr(w, http.StatusBadRequest, "invalid path: "+raw)
			return
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(rel))
		if workspacePathDenied(realRoot, abs) {
			writeErr(w, http.StatusForbidden, "access denied: "+rel)
			return
		}
		validPaths = append(validPaths, rel)
	}

	filename := fmt.Sprintf("workspace-%s.zip", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	seen := make(map[string]bool)
	var totalFiles int
	var totalBytes int64

	addFile := func(localRel, zipName string) bool {
		if totalFiles >= maxZipFiles || totalBytes >= maxZipBytes {
			return false
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(localRel))
		if workspacePathDenied(realRoot, abs) {
			return true
		}
		info, err := root.Lstat(localRel)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return true
		}
		name := cleanZipEntryPath(zipName)
		if name == "" || seen[name] {
			return true
		}
		seen[name] = true

		f, err := root.Open(localRel)
		if err != nil {
			return true
		}
		defer f.Close()

		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: info.ModTime(),
		}
		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			return false
		}
		remaining := maxZipBytes - totalBytes
		n, copyErr := io.Copy(ew, io.LimitReader(f, remaining))
		totalBytes += n
		totalFiles++
		return copyErr == nil
	}

	var walkDir func(localRel, zipPrefix string) bool
	walkDir = func(localRel, zipPrefix string) bool {
		if r.Context().Err() != nil || totalFiles >= maxZipFiles || totalBytes >= maxZipBytes {
			return false
		}
		abs := filepath.Join(realRoot, filepath.FromSlash(localRel))
		if workspacePathDenied(realRoot, abs) {
			return true
		}
		f, err := root.Open(localRel)
		if err != nil {
			return true
		}
		entries, readErr := f.ReadDir(-1)
		_ = f.Close()
		if readErr != nil {
			return true
		}
		for _, ent := range entries {
			if r.Context().Err() != nil || totalFiles >= maxZipFiles || totalBytes >= maxZipBytes {
				return false
			}
			childLocal := localRel + "/" + ent.Name()
			childZip := zipPrefix + "/" + ent.Name()
			info, err := root.Lstat(childLocal)
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if info.IsDir() {
				if !walkDir(childLocal, childZip) {
					return false
				}
			} else if info.Mode().IsRegular() {
				if !addFile(childLocal, childZip) {
					return false
				}
			}
		}
		return true
	}

	for _, rel := range validPaths {
		if r.Context().Err() != nil {
			break
		}
		info, err := root.Lstat(rel)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		base := path.Base(rel)
		if info.IsDir() {
			if !walkDir(rel, base) {
				break
			}
		} else if info.Mode().IsRegular() {
			if !addFile(rel, base) {
				break
			}
		}
	}
}

// POST /api/s3/download-zip — zips selected S3 files and folders recursively
// (decrypting on the fly when rclone crypt is enabled and using Tor when
// tor_for_downloads is enabled) and streams the .zip archive directly to the client.
func (s *Server) s3DownloadZip(w http.ResponseWriter, r *http.Request) {
	rt, err := s.getS3Runtime(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req s3ZipRequest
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

	validItems := make([]transferToWorkspaceItem, 0, len(req.Items))
	for _, item := range req.Items {
		rel, err := sanitizeS3RelPath(item.Path)
		if err != nil || rel == "" {
			writeErr(w, http.StatusBadRequest, "invalid path: "+item.Path)
			return
		}
		validItems = append(validItems, transferToWorkspaceItem{Path: rel, Dir: item.Dir})
	}

	filename := fmt.Sprintf("s3-storage-%s.zip", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	seen := make(map[string]bool)
	var totalFiles int
	var totalBytes int64

	addS3Object := func(ctx context.Context, rawKey, zipName string) bool {
		if ctx.Err() != nil || totalFiles >= maxZipFiles || totalBytes >= maxZipBytes {
			return false
		}
		name := cleanZipEntryPath(zipName)
		if name == "" || seen[name] {
			return true
		}
		seen[name] = true

		out, err := rt.client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String(rt.cfg.Bucket),
			Key:    aws.String(rawKey),
		})
		if err != nil {
			return true
		}
		defer out.Body.Close()

		var reader io.Reader = out.Body
		if rt.cipher != nil {
			dr, err := rt.cipher.DecryptReader(out.Body)
			if err != nil {
				return true
			}
			reader = dr
		}

		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		if out.LastModified != nil {
			hdr.Modified = *out.LastModified
		}
		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			return false
		}
		remaining := maxZipBytes - totalBytes
		n, copyErr := io.Copy(ew, io.LimitReader(reader, remaining))
		totalBytes += n
		totalFiles++
		return copyErr == nil
	}

	for _, item := range validItems {
		if r.Context().Err() != nil || totalFiles >= maxZipFiles || totalBytes >= maxZipBytes {
			break
		}
		base := path.Base(item.Path)
		if !item.Dir {
			key, err := rt.buildKey(item.Path, false)
			if err != nil {
				continue
			}
			if !addS3Object(r.Context(), key, base) {
				break
			}
			continue
		}

		prefix, err := rt.buildKey(item.Path, true)
		if err != nil {
			continue
		}
		var token *string
		for totalFiles < maxZipFiles && totalBytes < maxZipBytes {
			if r.Context().Err() != nil {
				break
			}
			out, err := rt.client.ListObjectsV2(r.Context(), &s3.ListObjectsV2Input{
				Bucket:            aws.String(rt.cfg.Bucket),
				Prefix:            aws.String(prefix),
				MaxKeys:           aws.Int32(1000),
				ContinuationToken: token,
			})
			if err != nil {
				break
			}
			for _, obj := range out.Contents {
				rawKey := aws.ToString(obj.Key)
				subEnc := strings.TrimPrefix(rawKey, prefix)
				if subEnc == "" || strings.HasSuffix(subEnc, "/") {
					continue
				}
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
				if !addS3Object(r.Context(), rawKey, base+"/"+strings.Join(decSegs, "/")) {
					return
				}
			}
			if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
				break
			}
			token = out.NextContinuationToken
		}
	}
}
