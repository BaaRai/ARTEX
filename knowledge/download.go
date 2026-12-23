package knowledge

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// CatalogDownload fetches one fixed, registered corpus URL to a bounded temp
// file. The caller must remove the returned file. Arbitrary URLs are never
// accepted, and every redirect is checked against the source's host set.
func CatalogDownload(ctx context.Context, spec SourceSpec) (string, func(), error) {
	if spec.URL == "" || spec.MaxBytes <= 0 {
		return "", nil, errors.New("catalog source URL and byte limit are required")
	}
	allowed := catalogHosts[spec.Name]
	start, err := url.Parse(spec.URL)
	if err != nil || start.Scheme != "https" || start.User != nil || !allowed[strings.ToLower(start.Hostname())] {
		return "", nil, errors.New("catalog URL is outside its HTTPS host allowlist")
	}
	client := &http.Client{Timeout: 30 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 6 || req.URL.Scheme != "https" || req.URL.User != nil || !allowed[strings.ToLower(req.URL.Hostname())] {
			return errors.New("catalog redirect is outside its HTTPS host allowlist")
		}
		return nil
	}}
	// THE FRAMEWORK's guarded source client uses this stable crawler identity.
	userAgent := "the-framework-kb/0.1"
	ext := catalogDownloadExtension(start.Path)
	if spec.Name == "intel-sdm" {
		ext = ".pdf"
	}
	if ext == "" {
		ext = ".data"
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, start.String(), nil)
		if err != nil {
			return "", nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("download %s: %w", spec.Name, err)
			if !retryableDownloadError(err) || attempt == 2 {
				return "", nil, lastErr
			}
			log.Printf("[knowledge] source %s transient fetch error; retry %d/2", spec.Name, attempt+1)
			if err := waitCatalogRetry(ctx, attempt); err != nil {
				return "", nil, err
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status := resp.StatusCode
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("download %s returned HTTP %d", spec.Name, status)
			if (status == http.StatusTooManyRequests || status >= 500) && attempt < 2 {
				log.Printf("[knowledge] source %s returned HTTP %d; retry %d/2", spec.Name, status, attempt+1)
				if err := waitCatalogRetry(ctx, attempt); err != nil {
					return "", nil, err
				}
				continue
			}
			return "", nil, lastErr
		}
		if resp.ContentLength > spec.MaxBytes {
			_ = resp.Body.Close()
			return "", nil, fmt.Errorf("%s download exceeds %d byte limit", spec.Name, spec.MaxBytes)
		}
		f, createErr := os.CreateTemp("", "artex-knowledge-*"+ext)
		if createErr != nil {
			_ = resp.Body.Close()
			return "", nil, createErr
		}
		path := f.Name()
		cleanup := func() { _ = os.Remove(path) }
		n, copyErr := io.Copy(f, io.LimitReader(resp.Body, spec.MaxBytes+1))
		bodyCloseErr := resp.Body.Close()
		closeErr := f.Close()
		if copyErr != nil || bodyCloseErr != nil || closeErr != nil {
			cleanup()
			lastErr = errors.Join(copyErr, bodyCloseErr, closeErr)
			if retryableDownloadError(lastErr) && attempt < 2 {
				log.Printf("[knowledge] source %s interrupted while saving; retry %d/2", spec.Name, attempt+1)
				if err := waitCatalogRetry(ctx, attempt); err != nil {
					return "", nil, err
				}
				continue
			}
			return "", nil, fmt.Errorf("download %s: %w", spec.Name, lastErr)
		}
		if n == 0 || n > spec.MaxBytes {
			cleanup()
			return "", nil, fmt.Errorf("%s download size %d is outside its limit", spec.Name, n)
		}
		return path, cleanup, nil
	}
	return "", nil, lastErr
}

func catalogDownloadExtension(sourcePath string) string {
	lower := strings.ToLower(sourcePath)
	if strings.HasSuffix(lower, ".tar.gz") || strings.Contains(lower, "/tar.gz/") {
		return ".tar.gz"
	}
	return filepath.Ext(sourcePath)
}

// DownloadGitHubTree is a bounded fallback for fixed GitHub catalog archives
// when codeload is throttling archive requests. It fetches Git metadata without
// blobs, then streams a bounded archive into staging before the importer reads it.
func DownloadGitHubTree(ctx context.Context, spec SourceSpec) (string, func(), error) {
	cloneURL, branch, ok := githubCloneSource(spec)
	if !ok {
		return "", nil, errors.New("source is not an allowlisted GitHub tree")
	}
	parent, err := os.MkdirTemp("", "artex-git-source-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(parent) }
	repo := filepath.Join(parent, "repo")
	cloneCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cloneCtx, "git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", "--depth=1", "--single-branch", "--branch", branch, cloneURL, repo)
	if output, err := cmd.CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("clone %s: %w: %s", spec.Name, err, strings.TrimSpace(string(output)))
	}
	archivePath := filepath.Join(parent, "github-tree.tar.gz")
	archive, err := os.Create(archivePath)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	archiveCtx, archiveCancel := context.WithTimeout(cloneCtx, 45*time.Minute)
	archiveCmd := exec.CommandContext(archiveCtx, "git", "-C", repo, "archive", "--format=tar", "FETCH_HEAD")
	pipe, err := archiveCmd.StdoutPipe()
	if err != nil {
		archiveCancel()
		_ = archive.Close()
		cleanup()
		return "", nil, err
	}
	if err = archiveCmd.Start(); err != nil {
		archiveCancel()
		_ = archive.Close()
		cleanup()
		return "", nil, fmt.Errorf("archive %s: %w", spec.Name, err)
	}
	zipper := gzip.NewWriter(archive)
	n, copyErr := io.Copy(zipper, io.LimitReader(pipe, spec.MaxBytes+1))
	if copyErr == nil && n <= spec.MaxBytes {
		copyErr = zipper.Close()
	} else {
		_ = zipper.Close()
	}
	if n > spec.MaxBytes {
		_ = archiveCmd.Process.Kill()
		copyErr = fmt.Errorf("%s checkout exceeds %d byte limit", spec.Name, spec.MaxBytes)
	}
	waitErr := archiveCmd.Wait()
	archiveCancel()
	closeErr := archive.Close()
	if copyErr != nil || waitErr != nil || closeErr != nil {
		cleanup()
		return "", nil, fmt.Errorf("stage %s checkout: %w", spec.Name, errors.Join(copyErr, waitErr, closeErr))
	}
	return archivePath, cleanup, nil
}

func githubCloneSource(spec SourceSpec) (string, string, bool) {
	allowed := catalogHosts[spec.Name]
	u, err := url.Parse(spec.URL)
	if err != nil || u.Scheme != "https" || !allowed[strings.ToLower(u.Hostname())] {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 6 || parts[0] == "" || parts[1] == "" || parts[3] != "refs" || parts[4] != "heads" {
		return "", "", false
	}
	var branch string
	if strings.EqualFold(u.Hostname(), "codeload.github.com") && parts[2] == "tar.gz" {
		branch = strings.Join(parts[5:], "/")
	} else if strings.EqualFold(u.Hostname(), "github.com") && parts[2] == "archive" {
		branch = strings.TrimSuffix(strings.Join(parts[5:], "/"), ".tar.gz")
	} else {
		return "", "", false
	}
	if branch == "" || strings.Contains(branch, "..") {
		return "", "", false
	}
	return "https://github.com/" + parts[0] + "/" + parts[1] + ".git", branch, true
}

func retryableDownloadError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr)
}

func waitCatalogRetry(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(250*(1<<attempt)) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

var catalogHosts = map[string]map[string]bool{
	"osv":               {"storage.googleapis.com": true},
	"cwe-latest":        {"cwe.mitre.org": true},
	"cvelist":           {"github.com": true, "codeload.github.com": true},
	"nuclei-templates":  {"github.com": true, "codeload.github.com": true},
	"exploitdb":         {"gitlab.com": true},
	"owasp-cheatsheets": {"github.com": true, "codeload.github.com": true},
	"owasp-wstg":        {"github.com": true, "codeload.github.com": true},
	"owasp-asvs":        {"github.com": true, "codeload.github.com": true},
	"owasp-top10":       {"github.com": true, "codeload.github.com": true},
	"owasp-mastg":       {"github.com": true, "codeload.github.com": true},
	"cisa-advisories":   {"www.cisa.gov": true},
	"intel-sdm":         {"cdrdv2.intel.com": true, "cdrdv2-public.intel.com": true},
	"sslbl":             {"sslbl.abuse.ch": true},
	"feodo-c2":          {"feodotracker.abuse.ch": true},
	"eset-malware-ioc":  {"github.com": true, "codeload.github.com": true},
	"phrack":            {"archives.phrack.org": true},
}

// DownloadPhrackArchives follows the archive index used by THE FRAMEWORK and
// stages every linked issue archive under a single bounded temporary directory.
func DownloadPhrackArchives(ctx context.Context, spec SourceSpec) (string, func(), error) {
	indexPath, removeIndex, err := CatalogDownload(ctx, spec)
	if err != nil {
		return "", nil, err
	}
	defer removeIndex()
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return "", nil, err
	}
	root, err := html.Parse(strings.NewReader(string(raw)))
	if err != nil {
		return "", nil, fmt.Errorf("parse Phrack archive index: %w", err)
	}
	base, _ := url.Parse(spec.URL)
	seen := map[string]bool{}
	var urls []*url.URL
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "a" {
			for _, attr := range node.Attr {
				if attr.Key != "href" {
					continue
				}
				candidate, parseErr := url.Parse(strings.TrimSpace(attr.Val))
				if parseErr != nil {
					continue
				}
				candidate = base.ResolveReference(candidate)
				name := strings.ToLower(path.Base(candidate.Path))
				if candidate.Scheme != "https" || candidate.Hostname() != "archives.phrack.org" || !strings.HasPrefix(name, "phrack") || !(strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz")) || seen[candidate.String()] {
					continue
				}
				seen[candidate.String()] = true
				urls = append(urls, candidate)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if len(urls) == 0 {
		return "", nil, errors.New("Phrack archive index contained no issue archives")
	}
	dir, err := os.MkdirTemp("", "artex-phrack-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	var total int64
	for _, archiveURL := range urls {
		if err := ctx.Err(); err != nil {
			cleanup()
			return "", nil, err
		}
		remaining := spec.MaxBytes - total
		if remaining <= 0 {
			cleanup()
			return "", nil, errors.New("Phrack archives exceed the total byte limit")
		}
		archiveSpec := spec
		archiveSpec.URL = archiveURL.String()
		archiveSpec.MaxBytes = remaining
		archivePath, removeArchive, downloadErr := CatalogDownload(ctx, archiveSpec)
		if downloadErr != nil {
			cleanup()
			return "", nil, downloadErr
		}
		info, statErr := os.Stat(archivePath)
		if statErr != nil {
			removeArchive()
			cleanup()
			return "", nil, statErr
		}
		total += info.Size()
		destination := filepath.Join(dir, filepath.Base(archiveURL.Path))
		if renameErr := os.Rename(archivePath, destination); renameErr != nil {
			removeArchive()
			cleanup()
			return "", nil, renameErr
		}
	}
	return dir, cleanup, nil
}
