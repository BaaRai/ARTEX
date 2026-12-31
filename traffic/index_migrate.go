package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// ftsMetaSchema records one-off maintenance already performed on the index, so
// a conversion runs once per database instead of on every start.
const ftsMetaSchema = `CREATE TABLE IF NOT EXISTS index_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);`

// indexMetaVisibleText marks the one-time rebuild that switched the full-text
// index from raw response bytes to the visible text of a page. A database that
// predates it still holds markup in ex_fts, so its searches see tags and its
// index stays as large as the bodies it records.
const indexMetaVisibleText = "fts_visible_text"

// indexMetaValue reads one maintenance marker. Missing means "not done yet".
func indexMetaValue(ctx context.Context, conn *sql.Conn, key string) (string, error) {
	var v string
	err := conn.QueryRowContext(ctx, `SELECT value FROM index_meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func setIndexMeta(ctx context.Context, conn *sql.Conn, key, value string) error {
	_, err := conn.ExecContext(ctx,
		`INSERT INTO index_meta(key,value) VALUES(?,?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ensureVisibleTextIndex rebuilds ex_fts once for a database created before the
// index held visible text instead of raw bytes. It is deliberately a startup
// step and not part of reclaim: it rewrites every row, so it wants the store to
// itself, and doing it lazily under the write lock would stall recording for as
// long as it takes.
//
// Safe on an empty or already-converted database: the marker makes it a no-op.
func (t *Traffic) ensureVisibleTextIndex(ctx context.Context) error {
	if !t.fts {
		return nil
	}
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, ftsMetaSchema); err != nil {
		return fmt.Errorf("create index metadata: %w", err)
	}
	done, err := indexMetaValue(ctx, conn, indexMetaVisibleText)
	if err != nil {
		return fmt.Errorf("read index metadata: %w", err)
	}
	if done != "" {
		return nil
	}

	rows, err := t.reindexVisibleText(ctx, conn)
	if err != nil {
		return err
	}
	if rows > 0 {
		slog.Info("[traffic] rebuilt the full-text index from visible text", "rows", rows)
	}
	return setIndexMeta(ctx, conn, indexMetaVisibleText, "1")
}

// reindexVisibleText rewrites every indexed row from the body it describes and
// returns how many rows it touched. The bodies are read in pages so a large
// store does not have to fit in memory, and each page is committed with its
// index writes so an interrupted run leaves a usable index behind.
func (t *Traffic) reindexVisibleText(ctx context.Context, conn *sql.Conn) (int, error) {
	total := 0
	var lastRowID int64
	const pageSize = 500

	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		rows, err := conn.QueryContext(ctx, `
SELECT e.rowid, e.url, b.req_head, b.req_body, b.req_blob, b.resp_head, b.resp_body, b.resp_blob
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.rowid > ?
ORDER BY e.rowid
LIMIT ?`, lastRowID, pageSize)
		if err != nil {
			return total, fmt.Errorf("read bodies to reindex: %w", err)
		}

		type pageRow struct {
			rowid                  int64
			url, reqHead, respHead string
			reqBody, respBody      []byte
			reqBlob, respBlob      sql.NullString
		}
		var page []pageRow
		for rows.Next() {
			var r pageRow
			if err := rows.Scan(&r.rowid, &r.url, &r.reqHead, &r.reqBody, &r.reqBlob,
				&r.respHead, &r.respBody, &r.respBlob); err != nil {
				rows.Close()
				return total, fmt.Errorf("scan body to reindex: %w", err)
			}
			page = append(page, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, err
		}
		if len(page) == 0 {
			return total, nil
		}

		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return total, err
		}
		for _, r := range page {
			// Advance the cursor for every row, including one skipped below: a
			// page whose rows are all skipped would otherwise leave lastRowID
			// unchanged, and the next iteration would read the same page forever.
			lastRowID = r.rowid
			// A body above maxInlineBody lives in the blob store, and only its
			// preview is inline: reading the column alone would index the preview
			// and silently drop the rest of the page.
			reqBody := t.bodyForReindex(r.reqBody, r.reqBlob)
			respBody := t.bodyForReindex(r.respBody, r.respBlob)
			// The request side keeps its own text: an uploaded file or a form is
			// what an operator searches for, and it is rarely markup.
			idx := strings.Join([]string{
				r.url,
				r.reqHead,
				indexTextFor(reqBody, contentTypeFromHead(r.reqHead)),
				r.respHead,
				indexTextFor(respBody, contentTypeFromHead(r.respHead)),
			}, "\n")
			// Only replace a row when the rebuilt text still carries something the
			// old index matched. A database can hold index rows whose bodies are
			// gone (pruned archives, hand-built fixtures); rewriting those with an
			// empty string would make a working search stop finding them, which is
			// worse than leaving them as they are.
			if !hasSearchableText(idx) {
				indexed, err := rowHasIndexText(ctx, tx, r.rowid)
				if err != nil {
					tx.Rollback() //nolint:errcheck // the caller reports the real error
					return total, fmt.Errorf("read the index entry of a row: %w", err)
				}
				if indexed {
					continue
				}
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO ex_fts(rowid,content) VALUES(?,?)`,
				r.rowid, string(clipBytes([]byte(idx), maxIndexBody))); err != nil {
				tx.Rollback() //nolint:errcheck // the caller reports the real error
				return total, fmt.Errorf("rewrite index row: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return total, err
		}
		total += len(page)
	}
}

// hasSearchableText reports whether a rebuilt index string carries any word at
// all. A row whose bodies are gone rebuilds to little more than its URL and
// headers, and replacing a working index entry with that loses recall.
func hasSearchableText(idx string) bool {
	for _, r := range idx {
		if r != ' ' && r != '\n' && r != '\t' && r != '\r' {
			return true
		}
	}
	return false
}

// rowHasIndexText reports whether rowid already has an entry in ex_fts, which is
// what makes it worth preserving when its body cannot be rebuilt. A query error
// is returned rather than reported as "no entry": treating a transient failure
// as absence would overwrite the row with empty text and lose the search.
func rowHasIndexText(ctx context.Context, tx *sql.Tx, rowid int64) (bool, error) {
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM ex_fts WHERE rowid=?`, rowid).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// bodyForReindex returns the full body for a row: the blob when it spilled,
// otherwise the inline column. A blob that cannot be read falls back to the
// preview so one damaged file does not abort the whole conversion.
func (t *Traffic) bodyForReindex(inline []byte, blob sql.NullString) []byte {
	if !blob.Valid || blob.String == "" {
		return inline
	}
	f, _, err := t.Blob(blob.String)
	if err != nil {
		slog.Warn("[traffic] could not read a spilled body while reindexing", "err", err)
		return inline
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxIndexBody))
	if err != nil {
		slog.Warn("[traffic] could not read a spilled body while reindexing", "err", err)
		return inline
	}
	return data
}

// contentTypeFromHead pulls Content-Type out of a stored header block. The
// blocks are kept verbatim, so this is a scan and not a parse.
func contentTypeFromHead(head string) string {
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(name), "content-type") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
