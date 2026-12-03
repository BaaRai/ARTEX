package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"unicode/utf8"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detect"
	"github.com/mkilijanek/artex/evidence"
)

// detectionLoader loads the text of a run's input from the frozen snapshot. It reads only what the snapshot
// names: the exchanges by their snapshot id and the worker trace of the finding's node. Selection and the byte
// budget are applied afterwards by the detect package.
type detectionLoader interface {
	Load(ctx context.Context, snap *detect.Snapshot, notes string) (detect.Input, error)
}

const (
	loadBodyBytes   = 4 << 10 // the largest body prefix selection can use
	loadTraceRows   = 200
	loadTraceDetail = 8 << 10
)

type serverDetectionLoader struct{ s *Server }

func (l serverDetectionLoader) Load(ctx context.Context, snap *detect.Snapshot, notes string) (detect.Input, error) {
	f := snap.Finding
	in := detect.Input{
		Finding: detect.FindingText{Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity, Status: f.Status,
			Summary: f.Summary, Evidence: f.Evidence, Report: f.Report},
		Assets: snap.Assets,
		Notes:  notes,
	}
	in.Routing = detect.RouteAssets(snap.Assets)
	store := l.s.evidenceStore()
	pg := l.s.m.pg
	for i, ref := range detect.OrderBindings(snap.Traffic) {
		b := detect.Binding{Ref: ref}
		if i < detect.MaxBindings {
			snapshot, err := pg.GetTrafficEvidenceSnapshot(ctx, ref.SnapshotID)
			if err != nil {
				b.Gone = true
			} else {
				b.ReqHead, b.RespHead = snapshot.ReqHead, snapshot.RespHead
				var gone bool
				b.ReqBody, gone = readDetectionBody(store, *snapshot, "request")
				var gone2 bool
				b.RespBody, gone2 = readDetectionBody(store, *snapshot, "response")
				b.Gone = gone || gone2
			}
		}
		in.Bindings = append(in.Bindings, b)
	}
	switch {
	case f.TaskID == nil:
		in.TraceOmitted = "no_task"
	case f.NodeID == nil:
		in.TraceOmitted = "no_intent"
	default:
		trace, err := l.trace(*f.TaskID, *f.NodeID)
		if err != nil {
			// The trace is context only: a failed read is recorded as omitted and the run goes on.
			log.Printf("[detect] finding=%d trace unreadable", f.ID)
			in.TraceOmitted = "unreadable"
		} else {
			in.Trace = trace
		}
	}
	return in, nil
}

func (l serverDetectionLoader) trace(taskID, nodeID int64) ([]detect.TraceStep, error) {
	task, err := l.s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		return nil, errors.New("task not found")
	}
	store := l.s.m.pg.Exploration(task.ExplorationID)
	rows, err := store.ActivityTrace(nodeID, loadTraceRows)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	details := map[int64]string{}
	if full, err := store.ActivityByIDs(ids); err == nil {
		for _, a := range full {
			d, _ := cutDetectionText(a.Detail, loadTraceDetail)
			details[a.ID] = d
		}
	}
	out := make([]detect.TraceStep, 0, len(rows))
	for _, r := range rows {
		out = append(out, detect.TraceStep{ID: r.ID, Summary: r.Summary, Detail: details[r.ID]})
	}
	return out, nil
}

func cutDetectionText(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// readDetectionBody reads a prefix of one stored body. An empty body is empty; a body that is not text becomes a
// one-line placeholder with its length and hash; a body that cannot be read (file gone, hash mismatch) reports
// gone, which the manifest records as evidence_gone.
func readDetectionBody(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string) (text string, gone bool) {
	length, hash := snapshot.ReqLen, snapshot.ReqHash
	if side == "response" {
		length, hash = snapshot.RespLen, snapshot.RespHash
	}
	if length == 0 {
		return "", false
	}
	f, total, err := store.OpenBody(snapshot, side)
	if err != nil {
		return "", true
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, loadBodyBytes))
	if err != nil {
		return "", true
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(trimPartialRune(raw, total > int64(len(raw)))) {
		return fmt.Sprintf("[binary body, %d bytes, sha256 %s]", total, hash), false
	}
	return string(trimPartialRune(raw, total > int64(len(raw)))), false
}

// trimPartialRune drops an incomplete trailing rune of a prefix that was cut inside a character.
func trimPartialRune(raw []byte, cut bool) []byte {
	if !cut {
		return raw
	}
	for i := 0; i < utf8.UTFMax && i < len(raw); i++ {
		if utf8.RuneStart(raw[len(raw)-1-i]) {
			if !utf8.FullRune(raw[len(raw)-1-i:]) {
				return raw[:len(raw)-1-i]
			}
			break
		}
	}
	return raw
}
