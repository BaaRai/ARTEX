package db

import (
	"bytes"
	"context"
	_ "embed"
	"log"
	"sync"
	"time"

	"github.com/mkilijanek/artex/db/catalog"
)

// referenceCatalog is the catalog a correct database has after startup (PostgreSQL 16): the same file the
// upgrade tests compare against. A schema change regenerates it (docs/schema-upgrade.md, "Changing the
// schema", step 6); the schema gate test pins its sha256, so the binary and the tests cannot disagree.
//
//go:embed testdata/upgrade/reference-catalog-pg16.txt
var referenceCatalog []byte

var (
	referenceOnce  sync.Once
	referenceLines []string
	referenceErr   error
)

func embeddedReference() ([]string, error) {
	referenceOnce.Do(func() {
		referenceLines, referenceErr = catalog.ReadReference(bytes.NewReader(referenceCatalog))
	})
	return referenceLines, referenceErr
}

// driftTimeout bounds the whole report: it runs while the schema lock is held, and a listing query that waits
// behind a foreign lock must not hold up the start. A timeout is a warning like any other error of the report.
var driftTimeout = 30 * time.Second

// driftOptions are the seams of the startup drift report (a test replaces the server version).
var driftOptions catalog.Options

// reportSchemaDrift logs the schema drift report. It runs on the connection that holds the schema advisory
// lock, after the migrations, so no other instance changes the catalog while it is read. It is report only:
// it changes nothing and has no error result, so that nothing of it can stop the start.
func reportSchemaDrift(ctx context.Context, q catalog.Queryer) {
	ref, err := embeddedReference()
	if err != nil {
		log.Print("[schema] drift: WARNING report failed, the start continues (the embedded reference cannot be read)")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, driftTimeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			log.Print("[schema] drift: WARNING report failed, the start continues (internal error)")
		}
	}()
	for _, line := range catalog.Report(ctx, q, ref, driftOptions) {
		log.Print("[schema] " + line)
	}
}
