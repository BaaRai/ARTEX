package knowledge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, start.String(), nil)
	if err != nil {
		return "", nil, err
	}
	userAgent := "ARTEX-Knowledge-Ingest/1.0"
	if spec.Name == "cisa-advisories" {
		// CISA's feed rejects generic client identifiers; use the same crawler
		// identity as THE FRAMEWORK's source worker.
		userAgent = "the-framework-kb/0.1"
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("download %s: %w", spec.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("download %s returned HTTP %d", spec.Name, resp.StatusCode)
	}
	if resp.ContentLength > spec.MaxBytes {
		return "", nil, fmt.Errorf("%s download exceeds %d byte limit", spec.Name, spec.MaxBytes)
	}
	ext := filepath.Ext(start.Path)
	if strings.HasSuffix(strings.ToLower(start.Path), ".tar.gz") {
		ext = ".tar.gz"
	}
	if spec.Name == "intel-sdm" {
		ext = ".pdf"
	}
	if ext == "" {
		ext = ".data"
	}
	f, err := os.CreateTemp("", "artex-knowledge-*"+ext)
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, spec.MaxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		cleanup()
		return "", nil, copyErr
	}
	if closeErr != nil {
		cleanup()
		return "", nil, closeErr
	}
	if n == 0 || n > spec.MaxBytes {
		cleanup()
		return "", nil, fmt.Errorf("%s download size %d is outside its limit", spec.Name, n)
	}
	return path, cleanup, nil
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
