package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestSetFindingCVSS covers the onda 5.1 contract: valid vector writes
// vector+score+confirmed and GetFinding returns them; an invalid vector errors
// naming the metric and leaves the row untouched; a second call overwrites
// (last write wins); a missing finding id is ErrFindingNotFound.
func TestSetFindingCVSS(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("cvss roundtrip", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "reflected XSS", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	ctx := context.Background()

	score, err := d.SetFindingCVSS(ctx, fid, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", true)
	if err != nil {
		t.Fatal(err)
	}
	if score != 7.5 {
		t.Fatalf("score = %v, want 7.5", score)
	}

	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %+v", err, f)
	}
	const wantVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" // canonical: CVSS:3.1-labelled
	if f.CvssVector != wantVector {
		t.Errorf("CvssVector = %q, want %q", f.CvssVector, wantVector)
	}
	if f.CvssScore == nil || *f.CvssScore != 7.5 {
		t.Errorf("CvssScore = %v, want 7.5", f.CvssScore)
	}
	if !f.CvssConfirmed {
		t.Error("CvssConfirmed = false, want true")
	}

	// Invalid value: error names the metric, row untouched.
	if _, err := d.SetFindingCVSS(ctx, fid, "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", false); err == nil || !strings.Contains(err.Error(), "AV") {
		t.Fatalf("bad-value err = %v, want error naming AV", err)
	}
	// Missing metric: error names PR.
	if _, err := d.SetFindingCVSS(ctx, fid, "AV:N/AC:L/UI:N/S:U/C:H/I:N/A:N", false); err == nil || !strings.Contains(err.Error(), "PR") {
		t.Fatalf("missing-metric err = %v, want error naming PR", err)
	}
	f2, _ := d.GetFinding(fid)
	if f2.CvssVector != wantVector || f2.CvssScore == nil || *f2.CvssScore != 7.5 || !f2.CvssConfirmed {
		t.Fatalf("row changed by invalid vectors: %+v", f2)
	}

	// Second call overwrites (last write wins); lowercase input canonicalized.
	score2, err := d.SetFindingCVSS(ctx, fid, "av:p/ac:h/pr:n/ui:n/s:u/c:l/i:l/a:h", false)
	if err != nil {
		t.Fatal(err)
	}
	f3, _ := d.GetFinding(fid)
	if f3.CvssVector != "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H" {
		t.Errorf("overwrite vector = %q", f3.CvssVector)
	}
	if f3.CvssScore == nil || *f3.CvssScore != score2 {
		t.Errorf("overwrite score = %v, want %v", f3.CvssScore, score2)
	}
	if f3.CvssConfirmed {
		t.Error("overwrite confirmed = true, want false")
	}

	if _, err := d.SetFindingCVSS(ctx, 999999999, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", true); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("missing id err = %v, want ErrFindingNotFound", err)
	}
}
