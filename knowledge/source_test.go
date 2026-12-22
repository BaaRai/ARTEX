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
	}
}
