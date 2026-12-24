package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// decoyWindowAfter is how many later exchanges are read along with an exchange
// that is older than the usual scan window.
const decoyWindowAfter = signalScanLimit / 2

// SuspectedDecoys returns, for the exchanges of the task that sit on a suspected
// decoy route or on a suspected honeypot host, why. An exchange that is not in
// the result is not suspected. Exchanges owned by another task are left out;
// exchanges missing from the store return an error wrapping
// db.ErrTrafficExchangeNotFound so callers fail closed.
func (t *Traffic) SuspectedDecoys(ctx context.Context, taskID int64, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	wantOwner := strconv.FormatInt(taskID, 10)
	for _, id := range ids {
		var rec deceptionRecord
		var rowID int64
		var owner string
		err := t.db.QueryRowContext(ctx, `SELECT rowid, COALESCE(task_id, ''), host, url FROM exchanges WHERE id = ?`, id).Scan(&rowID, &owner, &rec.Host, &rec.URL)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("traffic exchange %s: %w", id, db.ErrTrafficExchangeNotFound)
		}
		if err != nil {
			return nil, err
		}
		if owner != wantOwner {
			continue
		}
		authority := deceptionRecordAuthority(rec)
		opts := SignalOptions{Host: authority, Limit: 1}
		scan, err := t.exchangeMarks(ctx, opts, taskID)
		if err != nil {
			return nil, err
		}
		reason, scanned := scan.marks[id]
		hasBaseline := scan.baselineHosts[authority]
		if reason == "" && (!scanned || (scan.truncated && !hasBaseline)) {
			opts.maxRowID = rowID + decoyWindowAfter
			if scan, err = t.exchangeMarks(ctx, opts, taskID); err != nil {
				return nil, err
			}
			reason = scan.marks[id]
			hasBaseline = scan.baselineHosts[authority]
		}
		if reason == "" && scan.truncated && !hasBaseline {
			opts.maxRowID = rowID
			if scan, err = t.exchangeMarks(ctx, opts, taskID); err != nil {
				return nil, err
			}
			reason = scan.marks[id]
			hasBaseline = scan.baselineHosts[authority]
		}
		if reason == "" && scan.truncated && !hasBaseline {
			reason, err = t.guessedDecoyWithEarliestBaseline(ctx, taskID, authority, id, rowID)
			if err != nil {
				return nil, err
			}
		}
		if reason != "" {
			out[id] = reason
		}
	}
	return out, nil
}

// exchangeMarks holds every exchange that the scan read, with "" for the ones
// that nothing speaks against.
func (t *Traffic) exchangeMarks(ctx context.Context, opts SignalOptions, taskID int64) (decoyScan, error) {
	_, scan, err := t.scanSignals(ctx, opts, []int64{taskID}, false)
	if err == nil && scan.marks == nil {
		err = ctx.Err()
		if err == nil {
			err = errors.New("the traffic scan did not finish")
		}
	}
	return scan, err
}

// guessedDecoyWithEarliestBaseline reconstructs the application's earliest
// confirmed-route baseline when the window around id was truncated without
// seeing the root/baseline pages, and checks only guessedDecoys (never
// sequence-sensitive honeypot rules) over the earliest rows combined with the
// neighborhood of id.
func (t *Traffic) guessedDecoyWithEarliestBaseline(ctx context.Context, taskID int64, authority, targetID string, rowID int64) (string, error) {
	hostName, port, _, err := t.reportHost(authority, 1, signalDefaultLimit, signalMaxLimit)
	if err != nil {
		return "", err
	}
	whereSQL, whereArgs := buildSignalWhere(hostName, port, false)
	if cond, taskArgs := taskFilterSQL("e.task_id", []int64{taskID}); cond != "" {
		whereSQL += cond
		whereArgs = append(whereArgs, taskArgs...)
	}
	whereSQL += " AND e.rowid <= ?"
	whereArgs = append(whereArgs, rowID)

	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}
	seen := map[string]bool{}
	var records []deceptionRecord
	load := func(order string, limit int) error {
		q := `SELECT e.id, COALESCE(e.task_id, ''), lower(e.host), e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?), COALESCE(b.resp_blob, '')
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY ` + order + ` LIMIT ?`
		args := make([]any, 0, 1+len(whereArgs)+1)
		args = append(args, signalMaxBodyParse)
		args = append(args, whereArgs...)
		args = append(args, limit)
		rows, err := t.db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var id, rowTask, rowHost, method, tmpl, rawURL, ctype, respHead, respBlob string
			var status int
			var respBody []byte
			if err := rows.Scan(&id, &rowTask, &rowHost, &method, &tmpl, &rawURL, &status, &ctype, &respHead, &respBody, &respBlob); err != nil {
				return err
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			sigHost := rowHost
			if sigHost == "" {
				sigHost = displayHost
			}
			if port != "" && !strings.Contains(sigHost, ":") {
				sigHost = net.JoinHostPort(sigHost, port)
			}
			var respHeaders []HARHeader
			if respHead != "" {
				_, _, respHeaders = parseStoredResponseHead(respHead)
			}
			var respEncoding, respCT string
			for _, h := range respHeaders {
				switch strings.ToLower(strings.TrimSpace(h.Name)) {
				case "content-encoding":
					respEncoding = strings.TrimSpace(h.Value)
				case "content-type":
					respCT = strings.ToLower(strings.TrimSpace(h.Value))
				}
			}
			if respCT == "" {
				respCT = strings.ToLower(strings.TrimSpace(ctype))
			}
			mime := shortContentType(respCT)
			var decodedResp []byte
			if !isBinarySignalMIME(mime) {
				blobRead := false
				if respBlob != "" {
					decodedResp, blobRead = t.signalBlobPrefix(respBlob, respEncoding, signalMaxBodyParse)
					if !blobRead {
						return errors.New("the traffic scan did not finish")
					}
				}
				if (!blobRead || len(decodedResp) == 0) && len(respBody) > 0 {
					decodedResp = decodeSignalBodyPrefix(respBody, respEncoding, signalMaxBodyParse)
				}
			}
			records = append(records, deceptionRecord{
				ID: id, TaskID: rowTask, Host: sigHost, Method: canonicalMethod(method),
				Template: templateOrPath(tmpl, rawURL), URL: rawURL, Status: status,
				RespHeader: harHeadersToHTTP(respHeaders), RespBody: decodedResp,
			})
		}
		return rows.Err()
	}
	if err := load("e.ts ASC, e.rowid ASC", decoyWindowAfter); err != nil {
		return "", err
	}
	if err := load("e.ts DESC, e.rowid DESC", decoyWindowAfter); err != nil {
		return "", err
	}
	if len(records) == 0 {
		return "", nil
	}
	recordPaths := make([]string, len(records))
	hintsByRecord := make([][]RouteHint, len(records))
	targetPath := ""
	for i, rec := range records {
		recordPaths[i] = deceptionRecordPath(rec)
		hintsByRecord[i] = ExtractDeceptionRouteHintsAt(rec.RespBody, rec.RespHeader, rec.URL)
		if rec.ID == targetID {
			targetPath = recordPaths[i]
		}
	}
	if targetPath == "" {
		return "", nil
	}
	decoys, _ := guessedDecoys(records, recordPaths, hintsByRecord, authority)
	if _, ok := decoys[targetPath]; ok {
		return guessedDecoyReason, nil
	}
	return "", nil
}

// markExchanges says for each exchange of a group why it is suspected.
func markExchanges(marks map[string]string, records []deceptionRecord, paths []string, decoys map[string][]string, honeypot *PassiveSignal) {
	for i, rec := range records {
		reason := ""
		if _, ok := decoys[paths[i]]; ok {
			reason = guessedDecoyReason
		} else if honeypot != nil {
			families, _, _ := strings.Cut(strings.TrimPrefix(honeypot.Detail, "corroborated="), " ")
			reason = "suspected_llm_honeypot: the host shows " + families
		}
		marks[rec.ID] = reason
	}
}
