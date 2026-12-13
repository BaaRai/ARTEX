package db

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// runRetest drives one retest session to its terminal state with the given
// staged verdict, using the same calls the server makes, and returns its ID.
// captureTraffic binds one exchange during the session, which the promotion
// gate requires before a reproduced/fixed verdict may verify a finding.
func runRetest(t *testing.T, d *DB, fid int64, verdict, summary, finish string, captureTraffic bool) int64 {
	t.Helper()
	ctx := t.Context()
	r, c, _, err := d.CreateFindingRetest(ctx, fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start retest: ok=%v err=%v", ok, err)
	}
	if captureTraffic {
		bindRetestTraffic(t, d, fid)
	}
	if verdict != "" {
		if err := d.RecordFindingRetestResult(ctx, c.ID, verdict, summary, "retest evidence"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.FinishFindingRetest(r.ID, finish, ""); err != nil {
		t.Fatal(err)
	}
	return r.ID
}

// bindRetestTraffic attaches one captured exchange to the finding the way the
// retester's recorder does, so the promotion gate sees traffic from the session.
func bindRetestTraffic(t *testing.T, d *DB, fid int64) {
	t.Helper()
	snap := TrafficEvidenceSnapshot{
		SourceTrafficID: "retest-fixture-" + time.Now().Format("150405.000000000"),
		CapturedAt:      time.Now().Unix(),
		URL:             "https://target.example/retest",
		Method:          "GET",
		Status:          200,
		ReqHead:         "GET /retest HTTP/1.1\r\nHost: target.example\r\n\r\n",
		RespHead:        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		ReqHash:         "retest-req-hash",
		RespHash:        "retest-resp-hash",
	}
	snap.ID = TrafficSnapshotID(snap)
	err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		return AddFindingTrafficTx(tx, fid, []PreparedTrafficEvidence{{
			Ref:      TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof"},
			Snapshot: snap,
		}})
	})
	if err != nil {
		t.Fatalf("bind retest traffic: %v", err)
	}
	t.Cleanup(func() {
		// The binding's FK blocks the snapshot delete, and this cleanup runs
		// before retestDB's (LIFO), so unbind first.
		_, _ = d.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND snapshot_id=$2`, fid, snap.ID)
		_, _ = d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id=$1`, snap.ID)
	})
}

func verificationOf(t *testing.T, d *DB, fid int64) (status string, poe int, note string) {
	t.Helper()
	if err := d.QueryRow(`SELECT verification_status, poe_level, verification_note FROM findings WHERE id=$1`, fid).
		Scan(&status, &poe, &note); err != nil {
		t.Fatal(err)
	}
	return
}

func TestRetestReproducedVerifiesUnverifiedFinding(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "reproduced", "still exploitable with the original PoC", "completed", true)
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "reproduced") {
		t.Fatalf("verification after reproduced: status=%s note=%q", status, note)
	}
}

func TestRetestFixedVerifiesAndKeepsFixedStatus(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "fixed", "payload now rejected, control still works", "completed", true)
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "fixed") {
		t.Fatalf("verification after fixed: status=%s note=%q", status, note)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.Status != FindingFixed {
		t.Fatalf("human status after fixed retest = %q, want %q", f.Status, FindingFixed)
	}
}

func TestRetestInconclusiveDoesNotDowngradeVerified(t *testing.T) {
	d, fid := retestDB(t)
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	runRetest(t, d, fid, "inconclusive", "target unreachable from the retest session", "completed", false)
	status, poe, note := verificationOf(t, d, fid)
	if status != VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("verified finding after inconclusive: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestRetestFailedOrStoppedLeavesVerificationUnchanged(t *testing.T) {
	for _, finish := range []string{"failed", "stopped"} {
		t.Run(finish, func(t *testing.T) {
			d, fid := retestDB(t)
			if err := d.SetFindingVerification(fid, VerificationNotAssessed, 3, "earlier note"); err != nil {
				t.Fatal(err)
			}
			// A verdict staged before the session was cut off must not count.
			runRetest(t, d, fid, "reproduced", "staged before interruption", finish, true)
			status, poe, note := verificationOf(t, d, fid)
			if status != VerificationNotAssessed || poe != 3 || note != "earlier note" {
				t.Fatalf("after %s: status=%s poe=%d note=%q", finish, status, poe, note)
			}
		})
	}
}

func TestRetestUpgradesFromNotAssessedAndBlocked(t *testing.T) {
	for _, from := range []string{VerificationNotAssessed, VerificationBlocked} {
		t.Run(from, func(t *testing.T) {
			d, fid := retestDB(t)
			if err := d.SetFindingVerification(fid, from, 0, ""); err != nil {
				t.Fatal(err)
			}
			runRetest(t, d, fid, "reproduced", "reproduced on retest", "completed", true)
			if status, _, _ := verificationOf(t, d, fid); status != VerificationVerified {
				t.Fatalf("from %s after reproduced: status=%s", from, status)
			}
		})
	}
}

// The gate itself: a reproduced verdict with no traffic captured during the
// session must not verify the finding, and must say why.
func TestRetestWithoutTrafficDoesNotPromote(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "reproduced", "claimed reproduction, nothing captured", "completed", false)
	status, _, note := verificationOf(t, d, fid)
	if status == VerificationVerified {
		t.Fatalf("unverified finding promoted to verified without captured traffic")
	}
	if !strings.Contains(note, "no traffic captured") {
		t.Fatalf("note does not explain the withheld promotion: %q", note)
	}
}
