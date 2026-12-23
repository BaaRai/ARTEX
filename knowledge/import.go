package knowledge

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const importFileLimit = 16 << 20
const maxOSVArchiveExpandedBytes = 64 << 30
const maxPDFBytes = 64 << 20
const maxCWEXMLBytes = 64 << 20

// ImportCatalog downloads and imports one fixed, registered Framework-style
// source. OSV ZIP records are streamed into bounded-sized documents so the
// expanded corpus does not need temporary disk space.
func ImportCatalog(ctx context.Context, spec SourceSpec, sink RecordSink) (int64, error) {
	if spec.Name == "phrack" {
		path, cleanup, err := DownloadPhrackArchives(ctx, spec)
		if err != nil {
			return 0, err
		}
		defer cleanup()
		return ImportPath(ctx, spec, path, sink)
	}
	archive, cleanup, err := CatalogDownload(ctx, spec)
	if err != nil {
		if len(catalogHosts[spec.Name]) > 0 {
			if _, allowed := catalogHosts[spec.Name]["codeload.github.com"]; allowed {
				log.Printf("[knowledge] source %s switching to shallow GitHub checkout after archive download failed", spec.Name)
				tree, removeTree, cloneErr := DownloadGitHubTree(ctx, spec)
				if cloneErr != nil {
					return 0, errors.Join(err, cloneErr)
				}
				defer removeTree()
				return ImportPath(ctx, spec, tree, sink)
			}
		}
		return 0, err
	}
	defer cleanup()
	if spec.Name == "cisa-advisories" {
		return ImportCISAAdvisories(ctx, archive, sink)
	}
	if spec.Name == "cwe-latest" {
		return importCWEXMLZip(ctx, archive, spec.Name, sink)
	}
	if spec.Name != "osv" {
		return ImportPath(ctx, spec, archive, sink)
	}
	return importOSVArchive(ctx, archive, sink)
}

func importOSVArchive(ctx context.Context, archivePath string, sink RecordSink) (int64, error) {
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return 0, fmt.Errorf("open OSV archive: %w", err)
	}
	defer archive.Close()
	var expanded, count int64
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name), ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return count, err
		}
		if entry.UncompressedSize64 > importFileLimit {
			return count, fmt.Errorf("OSV archive member %q exceeds %d byte record limit", entry.Name, importFileLimit)
		}
		if entry.UncompressedSize64 > uint64(maxOSVArchiveExpandedBytes-expanded) {
			return count, fmt.Errorf("OSV archive exceeds %d byte expanded-data limit", maxOSVArchiveExpandedBytes)
		}
		expanded += int64(entry.UncompressedSize64)
		reader, err := entry.Open()
		if err != nil {
			return count, fmt.Errorf("open OSV archive member %q: %w", entry.Name, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(reader, importFileLimit+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			return count, errors.Join(readErr, closeErr)
		}
		if int64(len(raw)) > importFileLimit {
			return count, fmt.Errorf("OSV archive member %q exceeds %d byte record limit", entry.Name, importFileLimit)
		}
		if len(raw) == 0 {
			continue
		}
		if err := importOSVRecord(ctx, "osv", entry.Name, raw, sink); err != nil {
			return count, err
		}
		count++
	}
	if count == 0 {
		return 0, errors.New("OSV archive contains no supported records")
	}
	return count, nil
}

func importOSVRecord(ctx context.Context, source, name string, raw []byte, sink RecordSink) error {
	var head struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("parse OSV record %q: %w", name, err)
	}
	if head.ID == "" {
		return fmt.Errorf("OSV record %q has no ID", name)
	}
	doc := Document{ExternalID: head.ID, Title: head.ID, ContentType: "application/json", Raw: raw}
	derived, err := Derive(doc)
	if err != nil {
		return fmt.Errorf("derive OSV record %q: %w", name, err)
	}
	return sink.Document(ctx, source, doc, derived)
}

func importCWEXMLZip(ctx context.Context, archivePath, source string, sink RecordSink) (int64, error) {
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return 0, fmt.Errorf("open CWE XML archive: %w", err)
	}
	defer archive.Close()
	var total int64
	var xmlFiles int
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name), ".xml") {
			continue
		}
		xmlFiles++
		if entry.UncompressedSize64 > maxCWEXMLBytes {
			return total, fmt.Errorf("CWE XML member %q exceeds %d byte limit", filepath.Base(entry.Name), maxCWEXMLBytes)
		}
		file, err := entry.Open()
		if err != nil {
			return total, fmt.Errorf("open CWE XML member %q: %w", filepath.Base(entry.Name), err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, maxCWEXMLBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return total, errors.Join(readErr, closeErr)
		}
		if int64(len(raw)) > maxCWEXMLBytes {
			return total, fmt.Errorf("CWE XML member %q exceeds %d byte limit", filepath.Base(entry.Name), maxCWEXMLBytes)
		}
		count, err := importCWEXML(ctx, source, filepath.Base(entry.Name), raw, sink)
		if err != nil {
			return total, err
		}
		total += count
	}
	if xmlFiles == 0 || total == 0 {
		return total, errors.New("CWE archive contains no supported XML records")
	}
	return total, nil
}

// ImportPath streams an operator-staged archive or extracted repository into a
// versioned RecordSink. It indexes source text and metadata only; it never runs
// an exploit, template, script, or payload.
func ImportPath(ctx context.Context, spec SourceSpec, path string, sink RecordSink) (int64, error) {
	if sink == nil || strings.TrimSpace(path) == "" {
		return 0, errors.New("source and sink are required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if strings.EqualFold(spec.Kind, "osv-json") && !info.IsDir() && strings.HasSuffix(strings.ToLower(path), ".zip") {
		return importOSVArchive(ctx, path, sink)
	}
	if strings.EqualFold(spec.Kind, "pdf-text") && !info.IsDir() && strings.EqualFold(filepath.Ext(path), ".pdf") {
		return importIntelPDF(ctx, path, sink)
	}
	if !info.IsDir() && isOversizedExploitArtifact(spec.Kind, path, info.Size()) {
		file, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		defer file.Close()
		if err := emitArtifactReferenceStream(ctx, spec.Name, path, file, sink); err != nil {
			return 0, err
		}
		return 1, nil
	}
	var count int64
	emit := func(name string, raw []byte, contentType string) error {
		if len(raw) == 0 {
			return nil
		}
		if len(raw) > importFileLimit {
			if supportedImportFile(spec.Kind, name) {
				return fmt.Errorf("supported source file %q exceeds %d byte record limit", name, importFileLimit)
			}
			return nil
		}
		if strings.EqualFold(spec.Kind, "exploitdb-csv") && strings.HasSuffix(strings.ToLower(name), ".csv") {
			n, e := importExploitCSV(ctx, spec.Name, name, raw, sink)
			count += n
			return e
		}
		if strings.EqualFold(spec.Kind, "ioc-csv") && strings.HasSuffix(strings.ToLower(name), ".csv") {
			n, e := importIOCcsv(ctx, spec.Name, name, raw, sink)
			count += n
			return e
		}
		if strings.EqualFold(spec.Kind, "exploitdb-csv") && !strings.HasSuffix(strings.ToLower(name), ".csv") {
			if err := emitArtifactReference(ctx, spec.Name, name, raw, sink); err != nil {
				return err
			}
			count++
			return nil
		}
		if strings.EqualFold(spec.Kind, "cwe-xml") && strings.HasSuffix(strings.ToLower(name), ".xml") {
			n, e := importCWEXML(ctx, spec.Name, name, raw, sink)
			count += n
			return e
		}
		if strings.EqualFold(spec.Kind, "cisa-rss") && strings.HasSuffix(strings.ToLower(name), ".xml") {
			n, e := importCISARSS(ctx, spec.Name, raw, sink)
			count += n
			return e
		}
		if strings.EqualFold(spec.Kind, "cve-json5") || strings.EqualFold(spec.Kind, "osv-json") || strings.EqualFold(spec.Kind, "misp-tree") {
			if strings.EqualFold(spec.Kind, "misp-tree") && !strings.HasSuffix(strings.ToLower(name), ".json") {
				ext := strings.ToLower(filepath.Ext(name))
				if ext == ".md5" || ext == ".sha1" || ext == ".sha256" || ext == ".adoc" {
					id := filepath.ToSlash(name)
					doc := Document{ExternalID: id, Title: filepath.Base(name), ContentType: contentType, Raw: raw}
					derived, e := Derive(doc)
					if e != nil {
						return fmt.Errorf("derive MISP sidecar %q: %w", name, e)
					}
					if e = sink.Document(ctx, spec.Name, doc, derived); e != nil {
						return e
					}
					count++
					return nil
				}
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(name), ".json") {
				return nil
			}
			var external = filepath.ToSlash(name)
			if strings.EqualFold(spec.Kind, "cve-json5") {
				var head struct {
					Metadata struct {
						ID string `json:"cveId"`
					} `json:"cveMetadata"`
				}
				if json.Unmarshal(raw, &head) == nil && normalizeCVE(head.Metadata.ID) != "" {
					external = normalizeCVE(head.Metadata.ID)
				}
			}
			if strings.EqualFold(spec.Kind, "osv-json") {
				var head struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(raw, &head)
				if head.ID != "" {
					external = head.ID
				}
			}
			doc := Document{ExternalID: external, Title: external, ContentType: contentType, Raw: raw}
			derived, e := Derive(doc)
			if e != nil {
				var refusal ParseRefusal
				if errors.As(e, &refusal) {
					// Keep the complete source record searchable even when structured
					// extraction refuses an unusually dense or incomplete record.
					fallback := strings.TrimSpace(external + "\n" + string(raw))
					derived = DerivedDocument{Title: external, Content: fallback, Chunks: splitChunks(fallback),
						Entities: []Entity{{Kind: strings.ToLower(spec.Name), Key: external, Label: external}}}
				} else {
					return e
				}
			}
			if e = sink.Document(ctx, spec.Name, doc, derived); e != nil {
				return e
			}
			count++
			return nil
		}
		if strings.EqualFold(spec.Kind, "markdown-tree") || strings.EqualFold(spec.Kind, "text-tree") || strings.EqualFold(spec.Kind, "yaml-tree") {
			ext := strings.ToLower(filepath.Ext(name))
			if ext != ".md" && ext != ".markdown" && ext != ".txt" && ext != ".adoc" && ext != ".html" && ext != ".xml" && ext != ".pdf" && ext != ".yaml" && ext != ".yml" {
				return nil
			}
			// PDF files are retained as bounded source records only if an extractor
			// has staged text beside them; binary PDF bytes are not indexed as prose.
			if ext == ".pdf" {
				return nil
			}
			id := filepath.ToSlash(name)
			doc := Document{ExternalID: id, Title: filepath.Base(name), ContentType: contentType, Raw: raw}
			derived, e := Derive(doc)
			if e != nil {
				return fmt.Errorf("derive source file %q: %w", name, e)
			}
			if e = sink.Document(ctx, spec.Name, doc, derived); e != nil {
				return e
			}
			count++
			return nil
		}
		return nil
	}
	if info.IsDir() {
		err = filepath.WalkDir(path, func(file string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if strings.EqualFold(spec.Kind, "pdf-text") && strings.EqualFold(filepath.Ext(file), ".pdf") {
				n, importErr := importIntelPDF(ctx, file, sink)
				count += n
				return importErr
			}
			if strings.EqualFold(spec.Kind, "text-tree") && (strings.HasSuffix(strings.ToLower(file), ".tar.gz") || strings.HasSuffix(strings.ToLower(file), ".tgz")) {
				n, importErr := ImportPath(ctx, spec, file, sink)
				count += n
				return importErr
			}
			fileInfo, statErr := d.Info()
			if statErr != nil {
				return statErr
			}
			if isOversizedExploitArtifact(spec.Kind, file, fileInfo.Size()) {
				f, openErr := os.Open(file)
				if openErr != nil {
					return openErr
				}
				artifactErr := emitArtifactReferenceStream(ctx, spec.Name, file, f, sink)
				closeErr := f.Close()
				if artifactErr != nil || closeErr != nil {
					return errors.Join(artifactErr, closeErr)
				}
				count++
				return nil
			}
			f, e := os.Open(file)
			if e != nil {
				return e
			}
			raw, readErr := io.ReadAll(io.LimitReader(f, importFileLimit+1))
			closeErr := f.Close()
			if readErr != nil {
				return readErr
			}
			if closeErr != nil {
				return closeErr
			}
			return emit(file, raw, contentTypeFor(file))
		})
	} else if strings.HasSuffix(strings.ToLower(path), ".zip") {
		var archive *zip.ReadCloser
		archive, err = zip.OpenReader(path)
		if err == nil {
			defer archive.Close()
			for _, f := range archive.File {
				if f.FileInfo().IsDir() {
					continue
				}
				if ctx.Err() != nil {
					return count, ctx.Err()
				}
				if f.UncompressedSize64 > importFileLimit {
					if isOversizedExploitArtifact(spec.Kind, f.Name, int64(f.UncompressedSize64)) {
						r, openErr := f.Open()
						if openErr != nil {
							return count, openErr
						}
						artifactErr := emitArtifactReferenceStream(ctx, spec.Name, f.Name, r, sink)
						closeErr := r.Close()
						if artifactErr != nil || closeErr != nil {
							return count, errors.Join(artifactErr, closeErr)
						}
						count++
						continue
					}
					if supportedImportFile(spec.Kind, f.Name) {
						return count, fmt.Errorf("supported source file %q exceeds %d byte record limit", f.Name, importFileLimit)
					}
					continue
				}
				r, e := f.Open()
				if e != nil {
					return count, e
				}
				raw, e := io.ReadAll(io.LimitReader(r, importFileLimit+1))
				_ = r.Close()
				if e != nil {
					return count, e
				}
				if e = emit(filepath.Base(path)+":"+f.Name, raw, contentTypeFor(f.Name)); e != nil {
					return count, e
				}
			}
		}
	} else if strings.HasSuffix(strings.ToLower(path), ".tar.gz") || strings.HasSuffix(strings.ToLower(path), ".tgz") {
		var file *os.File
		file, err = os.Open(path)
		if err == nil {
			defer file.Close()
			var gz *gzip.Reader
			gz, err = gzip.NewReader(file)
			if err == nil {
				defer gz.Close()
				tr := tar.NewReader(gz)
				for {
					h, e := tr.Next()
					if e == io.EOF {
						break
					}
					if e != nil {
						err = e
						break
					}
					if h.Typeflag != tar.TypeReg {
						continue
					}
					if h.Size > importFileLimit {
						if isOversizedExploitArtifact(spec.Kind, h.Name, h.Size) {
							if err := emitArtifactReferenceStream(ctx, spec.Name, h.Name, tr, sink); err != nil {
								return count, err
							}
							count++
							continue
						}
						if supportedImportFile(spec.Kind, h.Name) {
							return count, fmt.Errorf("supported source file %q exceeds %d byte record limit", h.Name, importFileLimit)
						}
						continue
					}
					if ctx.Err() != nil {
						return count, ctx.Err()
					}
					raw, e := io.ReadAll(io.LimitReader(tr, importFileLimit+1))
					if e != nil {
						return count, e
					}
					if e = emit(filepath.Base(path)+":"+h.Name, raw, contentTypeFor(h.Name)); e != nil {
						return count, e
					}
				}
			}
		}
	} else {
		var file *os.File
		file, err = os.Open(path)
		var raw []byte
		if err == nil {
			raw, err = io.ReadAll(io.LimitReader(file, importFileLimit+1))
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
		}
		if err == nil {
			err = emit(filepath.Base(path), raw, contentTypeFor(path))
		}
	}
	if err != nil {
		return count, err
	}
	if count == 0 {
		return 0, fmt.Errorf("no supported records found in %s", path)
	}
	return count, nil
}

func contentTypeFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "application/json"
	case ".md", ".markdown":
		return "text/markdown"
	case ".html", ".xml":
		return "text/html"
	case ".csv":
		return "text/csv"
	case ".adoc":
		return "text/asciidoc"
	default:
		return "text/plain"
	}
}

func supportedImportFile(kind, name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch strings.ToLower(kind) {
	case "cve-json5", "osv-json":
		return ext == ".json"
	case "misp-tree":
		return ext == ".json" || ext == ".md5" || ext == ".sha1" || ext == ".sha256" || ext == ".adoc"
	case "exploitdb-csv":
		return true // non-CSV repository files are retained as inert references.
	case "ioc-csv":
		return ext == ".csv"
	case "cwe-xml", "cisa-rss":
		return ext == ".xml"
	case "markdown-tree", "text-tree", "yaml-tree":
		return ext == ".md" || ext == ".markdown" || ext == ".txt" || ext == ".adoc" || ext == ".html" || ext == ".xml" || ext == ".yaml" || ext == ".yml"
	case "pdf-text":
		return ext == ".pdf"
	default:
		return false
	}
}

func isOversizedExploitArtifact(kind, name string, size int64) bool {
	return strings.EqualFold(kind, "exploitdb-csv") && !strings.EqualFold(filepath.Ext(name), ".csv") && size > importFileLimit
}

func importIntelPDF(ctx context.Context, path string, sink RecordSink) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if info.Size() <= 0 || info.Size() > maxPDFBytes {
		return 0, fmt.Errorf("PDF source exceeds %d byte limit", maxPDFBytes)
	}
	pdf, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	hasher := sha256.New()
	if _, err = io.Copy(hasher, pdf); err != nil {
		_ = pdf.Close()
		return 0, err
	}
	if err = pdf.Close(); err != nil {
		return 0, err
	}
	fileHash := hasher.Sum(nil)
	cmd := exec.CommandContext(ctx, "pdftotext", "-layout", path, "-")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		return 0, fmt.Errorf("start pdftotext (install Poppler): %w", err)
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), importFileLimit)
	scanner.Split(splitPDFPage)
	var pages int64
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return pages, err
		}
		page := bytes.TrimSpace(scanner.Bytes())
		if len(page) == 0 {
			continue
		}
		pages++
		id := fmt.Sprintf("intel-sdm:%x:page:%04d", fileHash[:8], pages)
		raw := bytes.Clone(page)
		doc := Document{ExternalID: id, Title: fmt.Sprintf("Intel SDM page %d", pages), ContentType: "text/plain", Raw: raw}
		derived, deriveErr := Derive(doc)
		if deriveErr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return pages - 1, fmt.Errorf("derive Intel SDM page %d: %w", pages, deriveErr)
		}
		if err := sink.Document(ctx, "intel-sdm", doc, derived); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return pages, err
		}
	}
	if err = scanner.Err(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return pages, fmt.Errorf("read extracted PDF page: %w", err)
	}
	if err = cmd.Wait(); err != nil {
		return pages, fmt.Errorf("pdftotext failed: %w", err)
	}
	if pages == 0 {
		return 0, errors.New("PDF produced no text pages")
	}
	return pages, nil
}

func splitPDFPage(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\f'); i >= 0 {
		return i + 1, bytes.TrimSpace(data[:i]), nil
	}
	if atEOF && len(data) > 0 {
		return len(data), bytes.TrimSpace(data), nil
	}
	return 0, nil, nil
}

func emitArtifactReference(ctx context.Context, source, name string, raw []byte, sink RecordSink) error {
	digest := sha256.Sum256(raw)
	return emitArtifactReferenceDigest(ctx, source, name, digest[:], int64(len(raw)), sink)
}

func emitArtifactReferenceStream(ctx context.Context, source, name string, reader io.Reader, sink RecordSink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hasher := sha256.New()
	size, err := io.Copy(hasher, reader)
	if err != nil {
		return err
	}
	return emitArtifactReferenceDigest(ctx, source, name, hasher.Sum(nil), size, sink)
}

func emitArtifactReferenceDigest(ctx context.Context, source, name string, digest []byte, size int64, sink RecordSink) error {
	relative := filepath.ToSlash(name)
	id := "artifact:" + relative
	metadata, _ := json.Marshal(map[string]any{"sha256": fmt.Sprintf("%x", digest), "size_bytes": size, "handling": "reference_only", "execution": "disabled"})
	text := fmt.Sprintf("ExploitDB artifact reference: %s\nSHA-256: %x\nSize: %d bytes\nThis file is stored as inert provenance and was not executed or imported as payload text.", relative, digest, size)
	doc := Document{ExternalID: id, Title: filepath.Base(name), ContentType: "application/json", Raw: metadata}
	derived := DerivedDocument{Title: doc.Title, Content: text, Chunks: splitChunks(text), Entities: []Entity{{Kind: "artifact", Key: id, Label: filepath.Base(name), Data: metadata}}}
	if err := sink.Document(ctx, source, doc, derived); err != nil {
		return err
	}
	if artifactSink, ok := sink.(ArtifactSink); ok {
		return artifactSink.Artifact(ctx, source, id, "exploitdb-file", filepath.Base(name), relative, metadata)
	}
	return nil
}

func emitCSVRecord(ctx context.Context, source, id, title, rawText string, raw json.RawMessage, sink RecordSink) error {
	if id == "" {
		id = title
	}
	if id == "" {
		return nil
	}
	doc := Document{ExternalID: id, Title: title, ContentType: "application/json", Raw: raw}
	d := DerivedDocument{Title: title, Content: rawText, Chunks: splitChunks(rawText)}
	if len(d.Chunks) == 0 {
		return nil
	}
	d.Entities = []Entity{{Kind: source, Key: id, Label: title, Data: raw}}
	if err := addTextMentions(rawText, &d); err != nil {
		return err
	}
	return sink.Document(ctx, source, doc, d)
}

func importExploitCSV(ctx context.Context, source, name string, raw []byte, sink RecordSink) (int64, error) {
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return 0, err
	}
	cols := map[string]int{}
	for i, h := range header {
		cols[strings.ToLower(strings.TrimSpace(h))] = i
	}
	idx := func(row []string, key string) string {
		i, ok := cols[key]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return n, fmt.Errorf("parse ExploitDB CSV %q: %w", name, e)
		}
		id := idx(row, "id")
		desc := idx(row, "description")
		if id == "" || desc == "" {
			continue
		}
		meta := map[string]string{}
		for _, key := range []string{"file", "date_published", "author", "type", "platform", "port", "codes", "tags", "aliases"} {
			if value := idx(row, key); value != "" {
				meta[key] = value
			}
		}
		encoded, _ := json.Marshal(meta)
		text := desc + "\nExploitDB reference metadata: " + string(encoded) + "\nArtifact path: " + idx(row, "file") + " (stored as reference only; not executed)"
		if err := emitCSVRecord(ctx, source, "EDB-"+id, desc, text, encoded, sink); err != nil {
			return n, err
		}
		if artifactSink, ok := sink.(ArtifactSink); ok && idx(row, "file") != "" {
			if err := artifactSink.Artifact(ctx, source, "EDB-"+id, "exploitdb-file", filepath.Base(idx(row, "file")), filepath.ToSlash(idx(row, "file")), encoded); err != nil {
				return n, err
			}
		}
		n++
	}
	return n, nil
}

func importIOCcsv(ctx context.Context, source, name string, raw []byte, sink RecordSink) (int64, error) {
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.FieldsPerRecord = -1
	var n int64
	line := 0
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, fmt.Errorf("parse IOC CSV %q: %w", name, err)
		}
		line++
		if len(row) == 0 {
			continue
		}
		value := strings.TrimSpace(strings.Join(row, " "))
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		meta, _ := json.Marshal(map[string]any{"file": filepath.Base(name), "row": line})
		if err := emitCSVRecord(ctx, source, fmt.Sprintf("%s-%d", filepath.Base(name), line), value, value+"\nSource: "+filepath.Base(name), meta, sink); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

type cweXMLRecord struct {
	XMLName     xml.Name
	ID          string `xml:"ID,attr"`
	Name        string `xml:"Name,attr"`
	Abstraction string `xml:"Abstraction,attr"`
	Status      string `xml:"Status,attr"`
	Description string `xml:"Description"`
	Extended    string `xml:"Extended_Description"`
	Summary     string `xml:"Summary"`
	Content     string `xml:"Content"`
	Related     struct {
		Items []struct {
			Nature string `xml:"Nature,attr"`
			CWEID  string `xml:"CWE_ID,attr"`
		} `xml:"Related_Weakness"`
	} `xml:"Related_Weaknesses"`
}

func importCWEXML(ctx context.Context, source, name string, raw []byte, sink RecordSink) (int64, error) {
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	var n int64
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || (start.Name.Local != "Weakness" && start.Name.Local != "Category" && start.Name.Local != "View") {
			continue
		}
		var item cweXMLRecord
		if err = dec.DecodeElement(&item, &start); err != nil {
			return n, fmt.Errorf("decode CWE XML record: %w", err)
		}
		if item.ID == "" {
			continue
		}
		text := strings.TrimSpace(item.Name + "\n" + item.Description + "\n" + item.Extended + "\n" + item.Summary + "\n" + item.Content)
		if text == "" {
			continue
		}
		data, _ := json.Marshal(item)
		doc := Document{ExternalID: "CWE-" + item.ID, Title: "CWE-" + item.ID + ": " + item.Name, ContentType: "application/xml", Raw: data}
		entity := Entity{Kind: "cwe", Key: doc.ExternalID, Label: item.Name, Data: data}
		derived := DerivedDocument{Title: doc.Title, Content: text, Chunks: splitChunks(text), Entities: []Entity{entity}}
		for _, relation := range item.Related.Items {
			if !strings.EqualFold(relation.Nature, "ChildOf") {
				continue
			}
			parent := strings.TrimSpace(relation.CWEID)
			if parent == "" {
				continue
			}
			derived.Links = append(derived.Links, EntityLink{FromKind: "cwe", FromKey: doc.ExternalID, Relation: "child_of", ToKind: "cwe", ToKey: "CWE-" + parent})
			parentID, parentErr := strconv.ParseUint(parent, 10, 32)
			childID, childErr := strconv.ParseUint(item.ID, 10, 32)
			if parentErr == nil && childErr == nil {
				if coords, coordErr := PoincareCoordinates([]uint32{uint32(parentID), uint32(childID)}, 8); coordErr == nil {
					derived.Entities[0].HyperbolicCoords = coords
				}
			}
			break
		}
		if err = addTextMentions(text, &derived); err != nil {
			return n, err
		}
		if err = sink.Document(ctx, source, doc, derived); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

type cisaRSSItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	PubDate     string `xml:"pubDate"`
}

func importCISARSS(ctx context.Context, source string, raw []byte, sink RecordSink) (int64, error) {
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	var n int64
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "item" {
			continue
		}
		var item cisaRSSItem
		if err = dec.DecodeElement(&item, &start); err != nil {
			return n, fmt.Errorf("decode CISA RSS item: %w", err)
		}
		item.Title = strings.TrimSpace(item.Title)
		item.Link = strings.TrimSpace(item.Link)
		if item.Title == "" {
			continue
		}
		id := item.Link
		if id == "" {
			id = item.Title
		}
		data, _ := json.Marshal(item)
		text := item.Title + "\n" + item.Description + "\nAdvisory URL: " + item.Link
		doc := Document{ExternalID: id, Title: item.Title, URL: item.Link, ContentType: "application/rss+xml", ModifiedAt: item.PubDate, Raw: data}
		derived := DerivedDocument{Title: item.Title, Content: text, Chunks: splitChunks(text), Entities: []Entity{{Kind: "advisory", Key: id, Label: item.Title, Data: data}}}
		if err = addTextMentions(text, &derived); err != nil {
			return n, err
		}
		if err = sink.Document(ctx, source, doc, derived); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// ImportCISAAdvisories indexes the RSS feed plus up to 40 linked CISA advisory
// pages. Page requests are restricted to www.cisa.gov and spaced one second
// apart, matching the source's published crawl guidance.
func ImportCISAAdvisories(ctx context.Context, feedPath string, sink RecordSink) (int64, error) {
	raw, err := os.ReadFile(feedPath)
	if err != nil {
		return 0, err
	}
	if len(raw) > 8<<20 {
		return 0, errors.New("CISA advisory feed exceeds byte limit")
	}
	n, err := importCISARSS(ctx, "cisa-advisories", raw, sink)
	if err != nil {
		return n, err
	}
	var feed struct {
		Items []cisaRSSItem `xml:"channel>item"`
	}
	if err = xml.Unmarshal(raw, &feed); err != nil {
		return n, err
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 4 || req.URL.Scheme != "https" || req.URL.Hostname() != "www.cisa.gov" {
			return errors.New("CISA advisory redirect is outside allowlist")
		}
		return nil
	}}
	seen := map[string]bool{}
	pages := 0
	for _, item := range feed.Items {
		link := strings.TrimSpace(item.Link)
		parsed, parseErr := url.Parse(link)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Hostname() != "www.cisa.gov" || seen[parsed.String()] {
			continue
		}
		seen[parsed.String()] = true
		if pages >= 40 {
			break
		}
		if pages > 0 {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return n, ctx.Err()
			case <-timer.C:
			}
		}
		pages++
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
		if reqErr != nil {
			return n, fmt.Errorf("build CISA advisory request %q: %w", parsed.String(), reqErr)
		}
		req.Header.Set("User-Agent", "the-framework-kb/0.1")
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			return n, fmt.Errorf("fetch CISA advisory %q: %w", parsed.String(), reqErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			return n, fmt.Errorf("fetch CISA advisory %q: HTTP %d", parsed.String(), resp.StatusCode)
		}
		pageBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
		closeErr := resp.Body.Close()
		if readErr != nil {
			return n, fmt.Errorf("read CISA advisory %q: %w", parsed.String(), readErr)
		}
		if closeErr != nil {
			return n, fmt.Errorf("close CISA advisory %q: %w", parsed.String(), closeErr)
		}
		if len(pageBytes) > 8<<20 {
			return n, fmt.Errorf("CISA advisory %q exceeds 8 MiB", parsed.String())
		}
		text := htmlText(pageBytes)
		if len(strings.TrimSpace(text)) == 0 {
			return n, fmt.Errorf("CISA advisory %q contains no readable text", parsed.String())
		}
		id := parsed.String()
		doc := Document{ExternalID: id, Title: strings.TrimSpace(item.Title), URL: id, ContentType: "text/html", ModifiedAt: item.PubDate, Raw: []byte(text)}
		derived, deriveErr := Derive(doc)
		if deriveErr != nil {
			return n, fmt.Errorf("derive CISA advisory %q: %w", parsed.String(), deriveErr)
		}
		if err = sink.Document(ctx, "cisa-advisories", doc, derived); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func htmlText(raw []byte) string {
	root, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node, bool)
	walk = func(node *html.Node, hidden bool) {
		if node.Type == html.ElementNode && (node.Data == "script" || node.Data == "style" || node.Data == "nav" || node.Data == "footer") {
			hidden = true
		}
		if node.Type == html.TextNode && !hidden {
			value := strings.TrimSpace(node.Data)
			if value != "" {
				b.WriteString(value)
				b.WriteByte('\n')
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, hidden)
		}
	}
	walk(root, false)
	return b.String()
}
