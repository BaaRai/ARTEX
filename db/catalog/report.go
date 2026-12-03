package catalog

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ReferenceMajor is the PostgreSQL major version the embedded reference listing is made for. The listing
// queries read pg_catalog columns and functions whose output can differ between majors, so a report on
// another major would show differences that are not drift.
const ReferenceMajor = 16

// MaxReportLines caps the number of lines of one report, the summary line and the "more" line included.
const MaxReportLines = 50

// Options are the seams of Report. The zero value is the production behaviour.
type Options struct {
	// ServerMajor returns the PostgreSQL major version of the connected server. Nil: ask the server
	// (current_setting('server_version_num')). Tests use it to simulate another major version.
	ServerMajor func(ctx context.Context, q Queryer) (int, error)
}

func serverMajor(ctx context.Context, q Queryer) (int, error) {
	rows, err := q.QueryContext(ctx, `SELECT current_setting('server_version_num')::int / 10000`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var major int
	if rows.Next() {
		if err := rows.Scan(&major); err != nil {
			return 0, err
		}
	}
	return major, rows.Err()
}

// Report compares the catalog of the connected database with the reference listing (see ReadReference) and
// returns the report as log lines, without a timestamp or a prefix. It is report only: it never changes the
// database, and an error of its own becomes a warning line, never a Go error.
//
// The lines name objects and kinds of difference only ("missing", "extra", "changed"), never a definition,
// a hash, row data or a connection string, and there are at most MaxReportLines of them. On a PostgreSQL major
// other than ReferenceMajor it returns one line and sends no listing query.
//
// The caller holds the schema advisory lock, which is what keeps another instance's startup from changing the
// catalog while the listing is read.
func Report(ctx context.Context, q Queryer, reference []string, opt Options) []string {
	start := time.Now()
	major := opt.ServerMajor
	if major == nil {
		major = serverMajor
	}
	v, err := major(ctx, q)
	if err != nil {
		return []string{"drift: WARNING report failed, the start continues (read the server version: " + sqlState(err) + ")"}
	}
	if v != ReferenceMajor {
		return []string{fmt.Sprintf("drift: report skipped (PostgreSQL %d; the reference is for PostgreSQL %d)", v, ReferenceMajor)}
	}
	entries, err := Catalog(ctx, q)
	if err != nil {
		return []string{"drift: WARNING report failed, the start continues (" + err.Error() + ")"}
	}
	diff := DiffLines(reference, Lines(entries))
	elapsed := time.Since(start).Round(time.Millisecond)
	if len(diff) == 0 {
		return []string{fmt.Sprintf("drift: none (%d objects checked in %s)", len(entries), elapsed)}
	}
	notes := stateNotes(ctx, q) // best effort: a failure only drops the notes
	out := []string{fmt.Sprintf("drift: %d difference%s from the reference of this version, report only, nothing is changed (checked in %s)",
		len(diff), plural(len(diff)), elapsed)}
	for i, d := range diff {
		if len(out) == MaxReportLines-1 && len(diff)-i > 1 {
			out = append(out, fmt.Sprintf("drift: %d more differences not listed", len(diff)-i))
			break
		}
		out = append(out, "drift: "+formatDifference(d, notes))
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// formatDifference turns a DiffLines line into its report form: "unexpected" is called "extra", control
// characters of an object name are replaced (a name is whatever someone created), and a state note is added.
func formatDifference(diffLine string, notes map[string]string) string {
	kind, rest, _ := strings.Cut(diffLine, " ")
	if kind == "unexpected" {
		kind = "extra"
	}
	line := kind + " " + printable(rest)
	if kind == "changed" || kind == "extra" {
		if n, ok := notes[rest]; ok {
			line += " (" + n + ")"
		}
	}
	return line
}

// printable replaces every non-printable rune, so that an object name cannot add lines to the log.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return '?'
		}
		return r
	}, s)
}

// stateQuery lists the objects whose validity or enabled state is not the normal one, as (kind name note).
const stateQuery = `
SELECT 'index', ic.relname,
       CASE WHEN NOT i.indisvalid THEN 'not valid' ELSE 'not ready' END
  FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_namespace n ON n.oid = ic.relnamespace
 WHERE n.nspname = 'public' AND NOT (i.indisvalid AND i.indisready)
UNION ALL
SELECT 'constraint', c.relname || '.' || k.conname, 'not validated'
  FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT k.convalidated
UNION ALL
SELECT 'trigger', c.relname || '.' || t.tgname,
       CASE t.tgenabled WHEN 'D' THEN 'disabled' ELSE 'enabled only in some replication roles' END
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal AND t.tgenabled <> 'O'`

// stateNotes maps "kind name" to a short reason, for the objects of stateQuery.
func stateNotes(ctx context.Context, q Queryer) map[string]string {
	rows, err := q.QueryContext(ctx, stateQuery)
	if err != nil {
		return nil
	}
	defer rows.Close()
	notes := map[string]string{}
	for rows.Next() {
		var kind, name, note string
		if rows.Scan(&kind, &name, &note) != nil {
			return notes
		}
		notes[kind+" "+name] = note
	}
	return notes
}
