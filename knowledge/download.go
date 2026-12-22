package knowledge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	req.Header.Set("User-Agent", "ARTEX-Knowledge-Ingest/1.0")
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
	"cwe":               {"cwe.mitre.org": true},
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
}
