package knowledge

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestRetryableDownloadError(t *testing.T) {
	if !retryableDownloadError(io.EOF) || !retryableDownloadError(io.ErrUnexpectedEOF) {
		t.Fatal("truncated downloads should be retried")
	}
	if !retryableDownloadError(&net.DNSError{Err: "temporary lookup failure", IsTemporary: true}) {
		t.Fatal("temporary network failures should be retried")
	}
	if retryableDownloadError(context.Canceled) || retryableDownloadError(context.DeadlineExceeded) {
		t.Fatal("canceled and timed out syncs must not be retried")
	}
}

func TestCatalogSourcesCoverFrameworkCorpusAndEnableInitialSync(t *testing.T) {
	want := []string{
		"osv", "cwe-latest", "cvelist", "exploitdb", "phrack", "owasp-cheatsheets", "owasp-wstg",
		"owasp-asvs", "owasp-top10", "owasp-mastg", "cisa-advisories", "intel-sdm", "sslbl", "feodo-c2",
		"eset-malware-ioc", "nuclei-templates",
	}
	got := make(map[string]SourceSpec)
	for _, source := range CatalogSources() {
		got[source.Name] = source
	}
	for _, name := range want {
		source, ok := got[name]
		if !ok {
			t.Errorf("catalog is missing Framework source %q", name)
			continue
		}
		if !source.Enabled {
			t.Errorf("Framework source %q is not enabled for initial sync", name)
		}
		if source.URL == "" || source.MaxBytes <= 0 {
			t.Errorf("Framework source %q has no bounded download definition", name)
		}
		if !map[string]bool{
			"osv-json": true, "cwe-xml": true, "cve-json5": true, "yaml-tree": true,
			"exploitdb-csv": true, "text-tree": true, "markdown-tree": true,
			"cisa-rss": true, "pdf-text": true, "ioc-csv": true, "misp-tree": true,
		}[source.Kind] {
			t.Errorf("Framework source %q has no catalog importer for kind %q", name, source.Kind)
		}
	}
}

func TestDefaultDynamicSourcesHaveFetchHandlers(t *testing.T) {
	for _, source := range DefaultDynamicSources() {
		if source.Kind != "kev-json" && source.Kind != "epss-csv" {
			t.Errorf("dynamic source %q has no fetch handler for kind %q", source.Name, source.Kind)
		}
		if source.URL == "" || !source.Enabled {
			t.Errorf("dynamic source %q is not configured for initial sync", source.Name)
		}
	}
}

func TestGitHubTreeFallbackUsesOnlyFixedCatalogURLs(t *testing.T) {
	for _, source := range []struct {
		name, url, wantURL, wantBranch string
	}{
		{"cvelist", "https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main", "https://github.com/CVEProject/cvelistV5.git", "main"},
		{"owasp-wstg", "https://github.com/OWASP/wstg/archive/refs/heads/master.tar.gz", "https://github.com/OWASP/wstg.git", "master"},
	} {
		gotURL, gotBranch, ok := githubCloneSource(SourceSpec{Name: source.name, URL: source.url})
		if !ok || gotURL != source.wantURL || gotBranch != source.wantBranch {
			t.Errorf("githubCloneSource(%s) = (%q, %q, %v)", source.name, gotURL, gotBranch, ok)
		}
	}
	if _, _, ok := githubCloneSource(SourceSpec{Name: "cvelist", URL: "http://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main"}); ok {
		t.Fatal("insecure GitHub source URL should be rejected")
	}
}

func TestCatalogDownloadExtensionRecognizesGitHubTarPaths(t *testing.T) {
	for _, path := range []string{
		"/CVEProject/cvelistV5/tar.gz/refs/heads/main",
		"/OWASP/wstg/archive/refs/heads/master.tar.gz",
	} {
		if got := catalogDownloadExtension(path); got != ".tar.gz" {
			t.Errorf("catalogDownloadExtension(%q) = %q, want .tar.gz", path, got)
		}
	}
}
