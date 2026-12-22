package knowledge

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

type importTestSink struct{ ids []string }

func (s *importTestSink) Document(_ context.Context, _ string, d Document, _ DerivedDocument) error {
	s.ids = append(s.ids, d.ExternalID)
	return nil
}
func (*importTestSink) Enrichment(context.Context, string, EntityEnrichment) error { return nil }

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
