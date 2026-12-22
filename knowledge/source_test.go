package knowledge

import "testing"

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
