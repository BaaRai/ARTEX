package knowledge

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type importTestSink struct {
	ids      []string
	links    []EntityLink
	artifact []string
}

func (s *importTestSink) Document(_ context.Context, _ string, d Document, derived DerivedDocument) error {
	s.ids = append(s.ids, d.ExternalID)
	s.links = append(s.links, derived.Links...)
	return nil
}
func (*importTestSink) Enrichment(context.Context, string, EntityEnrichment) error { return nil }
func (s *importTestSink) Artifact(_ context.Context, _, externalID, _, _, _ string, _ json.RawMessage) error {
	s.artifact = append(s.artifact, externalID)
	return nil
}

func TestImportPathOpensStagedPhrackArchives(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"phrack1.tar.gz", "phrack2.tar.gz"} {
		path := filepath.Join(dir, name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tr := tar.NewWriter(gz)
		body := []byte("Issue notes and security research text")
		if err = tr.WriteHeader(&tar.Header{Name: "issue.txt", Mode: 0o600, Size: int64(len(body))}); err == nil {
			_, err = tr.Write(body)
		}
		if closeErr := tr.Close(); err == nil {
			err = closeErr
		}
		if closeErr := gz.Close(); err == nil {
			err = closeErr
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	sink := &importTestSink{}
	count, err := ImportPath(context.Background(), SourceSpec{Name: "phrack", Kind: "text-tree"}, dir, sink)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || len(sink.ids) != 2 {
		t.Fatalf("imported %d documents %v, want one from each archive", count, sink.ids)
	}
}

func TestImportCVEIdentityUsesMetadataNotDescriptionOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "record.json")
	raw := `{"containers":{"cna":{"descriptions":[{"lang":"en","value":"References CVE-2025-1111"}]}},"cveMetadata":{"cveId":"CVE-2025-2222"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &importTestSink{}
	if _, err := ImportPath(context.Background(), SourceSpec{Name: "cvelist", Kind: "cve-json5"}, path, sink); err != nil {
		t.Fatal(err)
	}
	if len(sink.ids) != 1 || sink.ids[0] != "CVE-2025-2222" {
		t.Fatalf("external ids = %v", sink.ids)
	}
}

func TestImportPathRejectsOversizedSupportedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "template.yaml")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", importFileLimit+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &importTestSink{}
	if _, err := ImportPath(context.Background(), SourceSpec{Name: "nuclei-templates", Kind: "yaml-tree"}, dir, sink); err == nil {
		t.Fatal("oversized supported template was silently skipped")
	}
	if len(sink.ids) != 0 {
		t.Fatalf("unexpected partial documents: %v", sink.ids)
	}
}

func TestImportExploitDBFailsOnMalformedCSVInsteadOfPublishingPartialSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files_exploits.csv")
	raw := "id,description,file\n1,valid,one.py\n\"2\"broken,malformed,two.py\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &importTestSink{}
	if _, err := ImportPath(context.Background(), SourceSpec{Name: "exploitdb", Kind: "exploitdb-csv"}, path, sink); err == nil {
		t.Fatal("malformed CSV row was silently skipped")
	}
}

func TestImportPathStreamsLargeExploitDBArtifactsAsReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large-exploit.py")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", importFileLimit+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &importTestSink{}
	count, err := ImportPath(context.Background(), SourceSpec{Name: "exploitdb", Kind: "exploitdb-csv"}, dir, sink)
	if err != nil || count != 1 || len(sink.ids) != 1 || len(sink.artifact) != 1 {
		t.Fatalf("large artifact import count=%d docs=%v artifacts=%v err=%v", count, sink.ids, sink.artifact, err)
	}
}

func TestImportCWEXMLZipImportsRecordsAndRelationships(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cwe.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	member, err := archive.Create("cwec_v4.18.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, err = member.Write([]byte(`<Weakness_Catalog><Weaknesses><Weakness ID="79" Name="Cross-site Scripting"><Description>Improper neutralization.</Description><Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="74"/></Related_Weaknesses></Weakness></Weaknesses></Weakness_Catalog>`))
	if err == nil {
		err = archive.Close()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	sink := &importTestSink{}
	count, err := importCWEXMLZip(context.Background(), path, "cwe-latest", sink)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(sink.ids) != 1 || sink.ids[0] != "CWE-79" {
		t.Fatalf("imported count=%d ids=%v", count, sink.ids)
	}
	if len(sink.links) != 1 || sink.links[0].Relation != "child_of" || sink.links[0].ToKey != "CWE-74" {
		t.Fatalf("CWE relationships = %+v", sink.links)
	}
}

func TestImportOSVArchiveStreamsRecordsAndRejectsOversizedMembers(t *testing.T) {
	t.Run("streams supported JSON records", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "osv.zip")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		archive := zip.NewWriter(file)
		member, err := archive.Create("OSV-2025-123.json")
		if err == nil {
			_, err = member.Write([]byte(`{"id":"OSV-2025-123","summary":"Example vulnerability"}`))
		}
		if err == nil {
			err = archive.Close()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
		sink := &importTestSink{}
		count, err := ImportPath(context.Background(), SourceSpec{Name: "osv", Kind: "osv-json"}, path, sink)
		if err != nil || count != 1 || len(sink.ids) != 1 || sink.ids[0] != "OSV-2025-123" {
			t.Fatalf("OSV import count=%d ids=%v err=%v", count, sink.ids, err)
		}
	})

	t.Run("rejects oversized record before extracting it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "osv-oversized.zip")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		archive := zip.NewWriter(file)
		member, err := archive.Create("oversized.json")
		if err == nil {
			_, err = member.Write([]byte(`{"id":"oversized","padding":"` + strings.Repeat("x", importFileLimit) + `"}`))
		}
		if err == nil {
			err = archive.Close()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
		sink := &importTestSink{}
		if _, err := importOSVArchive(context.Background(), path, sink); err == nil {
			t.Fatal("accepted an OSV member larger than the per-record bound")
		}
		if len(sink.ids) != 0 {
			t.Fatalf("stored partial oversized archive records: %v", sink.ids)
		}
	})
}
