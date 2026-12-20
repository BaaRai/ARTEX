package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCallbackReceiptIsScopedToItsEvidence(t *testing.T) {
	callback := boundBody{text: `{"message":"payload received"}`}
	callback.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, callback)
	unrelated := boundBody{text: `{"message":"unrelated response"}`}

	for _, bodies := range [][]boundBody{{callback}, {callback, unrelated}} {
		status, note := assessBoundQuotes([]string{"payload received"}, bodies)
		if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
			t.Fatalf("callback-only proof: status=%s note=%q", status, note)
		}
	}

	// A normal resource creation response is allowed to verify a finding even
	// when it uses 201. Receipt status alone is not a global rejection rule.
	created := boundBody{text: `user admin x7`}
	status, note := assessBoundQuotes([]string{"user admin x7"}, []boundBody{created})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("ordinary 201 response: status=%s note=%q", status, note)
	}
}

func TestCallbackBeaconDoesNotVerifyAndGenericJSONDoes(t *testing.T) {
	beacon := boundBody{text: `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"]}`}
	beacon.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{URL: "https://target.example/telemetry"}, beacon)
	status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{beacon})
	if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
		t.Fatalf("callback beacon: status=%s note=%q", status, note)
	}

	ordinary := boundBody{text: `{"hostname":"box","user":"admin","cwd":"/app","result":"uid=1000"}`}
	ordinary.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{URL: "https://target.example/users/1"}, ordinary)
	status, note = assessBoundQuotes([]string{"uid=1000"}, []boundBody{ordinary})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("ordinary application response: status=%s note=%q", status, note)
	}
}

func TestBeaconRequiresHostIdentityAndWorkspace(t *testing.T) {
	var beacon map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"]}`), &beacon); err != nil {
		t.Fatal(err)
	}
	if !beaconObject(beacon) {
		t.Fatal("complete operator beacon not recognized")
	}
	var ordinary map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"user":"admin","env":{"PATH":"x"}}`), &ordinary); err != nil {
		t.Fatal(err)
	}
	if beaconObject(ordinary) {
		t.Fatal("generic application fields treated as an operator beacon")
	}
}

func TestCallbackClaimDoesNotRejectNonReceiptStatusesOrOtherPaths(t *testing.T) {
	body := boundBody{text: `{"message":"result"}`}
	for _, snap := range []db.TrafficEvidenceSnapshot{
		{URL: "https://target.example/callback", Status: 200},
		{URL: "https://target.example/users", Status: 201},
	} {
		if got := callbackClaim(snap, body); got != "" {
			t.Fatalf("claim for %s status %d = %q", snap.URL, snap.Status, got)
		}
	}
}

func TestResponseStatusFallsBackToCapturedHeaders(t *testing.T) {
	got := responseStatus(db.FindingTrafficBinding{Snapshot: db.TrafficEvidenceSnapshot{
		RespHead: "HTTP/1.1 204 No Content\nContent-Length: 0",
	}})
	if got != 204 {
		t.Fatalf("header status = %d, want 204", got)
	}
}

func TestClaimReceiptRequiresCallbackPath(t *testing.T) {
	got := callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 202,
	}, boundBody{text: "accepted"})
	if got == "" || !strings.Contains(got, "receipt") {
		t.Fatalf("callback receipt claim = %q", got)
	}
}

func TestFindingVerificationKeepsUnrelatedArtifactFromPromotingCallback(t *testing.T) {
	callback := boundBody{text: `admin session issued`}
	callback.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, callback)
	unrelated := boundBody{text: `ordinary server response`}
	status, note := assessBoundQuotes([]string{"admin session issued"}, []boundBody{callback, unrelated})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("unrelated artifact promoted callback: status=%s note=%q", status, note)
	}
}

func TestTruncatedCallbackReceiptDoesNotVerify(t *testing.T) {
	body := boundBody{text: "admin session issued", truncated: true}
	body.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 201,
	}, body)
	status, note := assessBoundQuotes([]string{"admin session issued"}, []boundBody{body})
	if status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("truncated callback receipt: status=%s note=%q", status, note)
	}
}

func TestBeaconOnAnyPathDoesNotVerify(t *testing.T) {
	for _, rawURL := range []string{
		"https://target.example/telemetry",
		"https://target.example/collect",
		"https://target.example/api/v1/events",
	} {
		beacon := boundBody{text: `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"]}`}
		beacon.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{URL: rawURL, Status: 200}, beacon)
		status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{beacon})
		if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
			t.Fatalf("beacon at %s: status=%s note=%q", rawURL, status, note)
		}
	}
}

func TestCallbackAcknowledgementWithOutputStillVerifies(t *testing.T) {
	withOutput := boundBody{text: `{"accepted":true,"result":"uid=1000(admin)"}`}
	withOutput.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, withOutput)
	status, note := assessBoundQuotes([]string{"uid=1000(admin)"}, []boundBody{withOutput})
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("callback body with output: status=%s note=%q", status, note)
	}

	bare := boundBody{text: `{"accepted":true,"message":"payload received"}`}
	bare.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/callback", Status: 200,
	}, bare)
	if bare.claimOnly == "" {
		t.Fatal("acknowledgement-only body was not classified as a receipt")
	}
}

func TestTruncatedCompleteBeaconDoesNotVerify(t *testing.T) {
	body := boundBody{
		text:      `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"]}` + strings.Repeat(" ", 64),
		truncated: true,
	}
	body.claimOnly = callbackClaim(db.TrafficEvidenceSnapshot{
		URL: "https://target.example/telemetry", Status: 200,
	}, body)
	status, note := assessBoundQuotes([]string{"workspace"}, []boundBody{body})
	if status != db.VerificationUnverified || !strings.Contains(note, "beacon") {
		t.Fatalf("truncated complete beacon: status=%s note=%q", status, note)
	}
}
