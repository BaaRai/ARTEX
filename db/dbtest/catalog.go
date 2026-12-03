package dbtest

import (
	"context"
	"io"

	"github.com/mkilijanek/artex/db/catalog"
)

// The catalog listing lives in package db/catalog, which the server binary shares; these are the
// names the tests already use.

// Queryer is what Catalog and Digests need from *sql.DB, *sql.Conn or *sql.Tx.
type Queryer = catalog.Queryer

// Entry is one catalog object: a kind, a name without spaces and its definition text.
type Entry = catalog.Entry

// Lines returns the sorted listing lines of entries.
func Lines(entries []Entry) []string { return catalog.Lines(entries) }

// Catalog lists the schema objects of the connected database, sorted by kind and name.
func Catalog(ctx context.Context, q Queryer) ([]Entry, error) { return catalog.Catalog(ctx, q) }

// ReadReference parses a reference listing (see catalog.ReadReference).
func ReadReference(r io.Reader) ([]string, error) { return catalog.ReadReference(r) }

// DiffLines compares two sorted listings (see catalog.DiffLines).
func DiffLines(want, got []string) []string { return catalog.DiffLines(want, got) }

// Count returns how many entries have the given kind.
func Count(entries []Entry, kind string) int { return catalog.Count(entries, kind) }
