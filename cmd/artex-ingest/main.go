// Command artex-ingest imports operator-staged vulnerability and guidance
// sources offline, keeping large corpus downloads and embedding work out of the
// live agent server process.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

type sink struct {
	store      *db.KnowledgeStore
	generation string
}

func (s *sink) Document(ctx context.Context, source string, doc knowledge.Document, d knowledge.DerivedDocument) error {
	chunks := make([]db.KnowledgeChunk, 0, len(d.Chunks))
	for _, v := range d.Chunks {
		chunks = append(chunks, db.KnowledgeChunk{Ordinal: v.Ordinal, Text: v.Text})
	}
	entities := make([]db.KnowledgeEntity, 0, len(d.Entities))
	for _, v := range d.Entities {
		entities = append(entities, db.KnowledgeEntity{Kind: v.Kind, Key: v.Key, Label: v.Label, Data: v.Data, HilbertIndex: v.HilbertIndex, HyperbolicCoords: v.HyperbolicCoords})
	}
	links := make([]db.KnowledgeLink, 0, len(d.Links))
	for _, v := range d.Links {
		links = append(links, db.KnowledgeLink{FromKind: v.FromKind, FromKey: v.FromKey, Relation: v.Relation, ToKind: v.ToKind, ToKey: v.ToKey})
	}
	var modified *time.Time
	if parsed, e := time.Parse(time.RFC3339, doc.ModifiedAt); e == nil {
		modified = &parsed
	}
	if e := s.store.PutDocument(ctx, s.generation, db.KnowledgeDocument{SourceName: source, ExternalID: doc.ExternalID, Title: d.Title, URL: doc.URL, ContentType: doc.ContentType, Content: d.Content, ModifiedAt: modified}, chunks, entities, links); e != nil {
		return e
	}
	for _, v := range d.Enrichments {
		var observed time.Time
		if parsed, e := time.Parse(time.RFC3339, v.ObservedAt); e == nil {
			observed = parsed
		}
		if e := s.store.PutEnrichment(ctx, s.generation, source, db.KnowledgeEnrichment{Kind: v.Kind, Key: v.Key, ValueKind: v.ValueKind, Data: v.Data, ObservedAt: observed}); e != nil {
			return e
		}
	}
	return nil
}
func (s *sink) Enrichment(context.Context, string, knowledge.EntityEnrichment) error { return nil }

func (s *sink) Artifact(ctx context.Context, source, externalID, kind, name, uri string, metadata json.RawMessage) error {
	return s.store.PutArtifact(ctx, s.generation, source, externalID, kind, name, uri, metadata)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (err error) {
	sourceName := flag.String("source", "", "registered source name")
	path := flag.String("path", "", "path to a zip/tar.gz archive or extracted source directory")
	fetch := flag.Bool("fetch", false, "download the registered source URL to a bounded temporary file")
	flag.Parse()
	if *sourceName == "" || (*path == "" && !*fetch) || (*path != "" && *fetch) {
		fmt.Fprintln(os.Stderr, "usage: artex-ingest -source <name> (-path <archive-or-directory> | -fetch)")
		os.Exit(2)
	}
	var spec *knowledge.SourceSpec
	for _, v := range knowledge.CatalogSources() {
		if v.Name == *sourceName {
			x := v
			spec = &x
			break
		}
	}
	if spec == nil {
		fmt.Fprintf(os.Stderr, "unknown offline knowledge source %q\n", *sourceName)
		os.Exit(2)
	}
	inputPath := *path
	var removeDownload func()
	dsn, _, err := db.DSN()
	if err != nil {
		return err
	}
	database, err := db.Open(dsn)
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *fetch {
		if spec.Name == "osv" {
			return fmt.Errorf("OSV all.zip has millions of entries; expand it to a directory first and pass -path")
		}
		if spec.Name == "phrack" {
			return fmt.Errorf("Phrack's registered URL is an archive index; download its tarballs and pass a directory containing them with -path")
		}
		inputPath, removeDownload, err = knowledge.CatalogDownload(ctx, *spec)
		if err != nil {
			return err
		}
		defer removeDownload()
	}
	store := database.Knowledge()
	if err = store.EnsureSource(ctx, db.KnowledgeSource{Name: spec.Name, Kind: spec.Kind, URL: spec.URL, LicenseNote: spec.License, Enabled: true}); err != nil {
		return err
	}
	if _, err = store.SetSourceEnabled(ctx, spec.Name, true); err != nil {
		return err
	}
	lease, acquired, err := store.TrySyncLock(ctx, spec.Name)
	if err != nil {
		return err
	}
	if !acquired {
		return fmt.Errorf("knowledge source %q is already syncing", spec.Name)
	}
	defer lease.Release()
	generation, err := store.BeginSync(ctx, spec.Name)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = store.FailSync(context.Background(), spec.Name, generation, err.Error(), false)
		}
	}()
	var count int64
	if *fetch && spec.Name == "cisa-advisories" {
		count, err = knowledge.ImportCISAAdvisories(ctx, inputPath, &sink{store: store, generation: generation})
	} else {
		count, err = knowledge.ImportPath(ctx, *spec, inputPath, &sink{store: store, generation: generation})
	}
	if err != nil {
		return err
	}
	if err = store.CompleteSync(ctx, spec.Name, generation, ""); err != nil {
		return err
	}
	lease.Release()
	fmt.Printf("Imported %d records from %s\n", count, spec.Name)
	if embedder := knowledge.NewEmbedderFromEnv(); embedder != nil {
		backfill(ctx, store, embedder, *sourceName)
	}
	return nil
}

func backfill(ctx context.Context, store *db.KnowledgeStore, embedder *knowledge.Embedder, sourceName string) {
	embedder = embedder.Snapshot()
	for {
		chunks, err := store.PendingEmbeddingChunks(ctx, embedder.Model, sourceName, 128)
		if err != nil {
			log.Printf("embedding backfill unavailable: %v", err)
			return
		}
		if len(chunks) == 0 {
			return
		}
		texts := make([]string, len(chunks))
		for i := range chunks {
			texts[i] = chunks[i].Text
		}
		vectors, err := embedder.Embed(ctx, texts)
		if err != nil {
			log.Printf("embedding backfill paused: %v", err)
			return
		}
		if err = store.PutChunkEmbeddings(ctx, embedder.Model, chunks, vectors); err != nil {
			log.Printf("embedding backfill write failed: %v", err)
			return
		}
	}
}
