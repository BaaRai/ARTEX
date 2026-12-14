package validators

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// volatileHeaderKeys are the response headers that legitimately vary between
// two otherwise-identical responses (timestamps, cookies, framing). They never
// count as a reaction: the stability verdict is computed over status and the
// exact body hash only, which is why these keys cannot flip it.
var volatileHeaderKeys = map[string]bool{
	"Date":              true,
	"Set-Cookie":        true,
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Connection":        true,
}

// CleanReplay sends the original captured request twice and reports whether
// the target answered identically both times (same status, same body bytes —
// volatile headers excluded by construction). A target that varies on its own
// makes any later probe reaction unattributable, so stability is the
// precondition for every validator.
//
// Returns the stability flag plus one-line evidence notes (what matched, or
// where the two replies diverged — size delta and first differing byte).
func CleanReplay(ctx context.Context, c Client, snap Snapshot) (stable bool, ev []string) {
	_, stable, ev = cleanReplay(ctx, c, snap)
	return stable, ev
}

// cleanReplay is CleanReplay that also returns the first reply, so a class can
// compare its probes against it without another (possibly mutating) replay.
func cleanReplay(ctx context.Context, c Client, snap Snapshot) (base *Capture, stable bool, ev []string) {
	base, err := sendSnapshot(ctx, c, snap)
	if err != nil {
		return nil, false, []string{"baseline request error: " + err.Error()}
	}
	rep, err := sendSnapshot(ctx, c, snap)
	if err != nil {
		return nil, false, []string{"replay request error: " + err.Error()}
	}
	if base.Status != rep.Status {
		return nil, false, []string{fmt.Sprintf("status drift %d->%d", base.Status, rep.Status)}
	}
	hb := sha256.Sum256(base.Body)
	hr := sha256.Sum256(rep.Body)
	if !bytes.Equal(hb[:], hr[:]) {
		return nil, false, []string{bodyDeltaNote(base.Body, rep.Body)}
	}
	return base, true, []string{fmt.Sprintf("identical status=%d sha256=%s", base.Status, hex.EncodeToString(hb[:])[:12])}
}

func sendSnapshot(ctx context.Context, c Client, snap Snapshot) (*Capture, error) {
	req, err := requestFromSnapshot(ctx, snap)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req)
}

// bodyDeltaNote describes how two response bodies diverge, truncated to stay
// embeddable in a report line: size delta plus the first differing byte.
func bodyDeltaNote(a, b []byte) string {
	note := fmt.Sprintf("body size %d->%d", len(a), len(b))
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return note + fmt.Sprintf(", first diff byte %d (0x%02x vs 0x%02x)", i, a[i], b[i])
		}
	}
	return note
}
