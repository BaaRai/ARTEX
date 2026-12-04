package detect

import "time"

// TrafficRef is one bound exchange as the run snapshot froze it.
type TrafficRef struct {
	BindingID  int64  `json:"binding_id"`
	SnapshotID string `json:"snapshot_id"`
	Role       string `json:"role"`
	Position   int    `json:"position"`
	CapturedAt int64  `json:"captured_at"` // Unix seconds, UTC
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     int    `json:"status"`
	ReqLen     int64  `json:"req_len"`
	RespLen    int64  `json:"resp_len"`
	ReqHash    string `json:"req_hash"`
	RespHash   string `json:"resp_hash"`
}

// TimeWindow is the attack window derived from the bound traffic.
type TimeWindow struct {
	Start time.Time
	End   time.Time
}

// Window derives the attack window from the snapshot's traffic: the earliest and latest capture of the bindings
// that are not role 'baseline' (reference requests are legitimate traffic). No such binding means no window
// (ok=false); one binding gives a zero-length window. It is a pure function of the stored snapshot, so nothing a
// model writes can move it.
func Window(traffic []TrafficRef) (TimeWindow, bool) {
	var w TimeWindow
	have := false
	for _, t := range traffic {
		if t.Role == "baseline" || t.CapturedAt <= 0 {
			continue
		}
		at := time.Unix(t.CapturedAt, 0).UTC()
		if !have {
			w.Start, w.End, have = at, at, true
			continue
		}
		if at.Before(w.Start) {
			w.Start = at
		}
		if at.After(w.End) {
			w.End = at
		}
	}
	return w, have
}

// RFC3339 renders the window as RFC 3339 UTC strings.
func (w TimeWindow) RFC3339() (start, end string) {
	return w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339)
}
