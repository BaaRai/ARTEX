package intercept

import "testing"

// TestArgvDenyRuleUnwrapsSimpleLaunchers pins deny/ask matching through the
// simple launchers the always-allow denylist already names as programs that
// run their arguments as a command. wrapperSpecs had no entry for them, so
// an argv deny rule for ["rm"] did not match toybox rm, unbuffer rm or
// proxychains rm, and screen was missing from the denylist altogether even
// though tmux is on it.
func TestArgvDenyRuleUnwrapsSimpleLaunchers(t *testing.T) {
	for _, cmd := range []string{
		`toybox rm -rf /tmp/x`,
		`unbuffer rm -rf /tmp/x`,
		`unbuffer -p rm -rf /tmp/x`,
		`rlwrap rm -rf /tmp/x`,
		`rlwrap -f words.txt rm -rf /tmp/x`,
		`rlwrap --history-filename hist.txt rm -rf /tmp/x`,
		`proxychains rm -rf /tmp/x`,
		`proxychains4 -q rm -rf /tmp/x`,
		`proxychains4 -f proxy.conf rm -rf /tmp/x`,
		`torsocks rm -rf /tmp/x`,
		`torsocks -u user rm -rf /tmp/x`,
		`ssh-agent rm -rf /tmp/x`,
		`ssh-agent -t 3600 rm -rf /tmp/x`,
		`screen rm -rf /tmp/x`,
		`screen -dmS work rm -rf /tmp/x`,
		`screen -S work -dm rm -rf /tmp/x`,
	} {
		dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" {
			t.Errorf("deny rm on %q: got (%s, %v), want deny", cmd, dec.Action, ok)
		}
	}
	// The same launchers running a harmless command stay unmatched, and
	// their non-executing modes run nothing at all.
	for _, cmd := range []string{
		`toybox ls /tmp`,
		`unbuffer ls /tmp`,
		`rlwrap ls /tmp`,
		`proxychains4 -q ls /tmp`,
		`torsocks ls /tmp`,
		`ssh-agent ls /tmp`,
		`screen -ls`,
		`toybox --list`,
	} {
		if dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(cmd)); ok {
			t.Errorf("deny rm on %q: got %s, want no match", cmd, dec.Action)
		}
	}
	// screen runs its arguments as a command like tmux does, so an argv
	// allow rule may never name it either.
	if !ArgvAllowDenied("screen") {
		t.Error("ArgvAllowDenied(screen) = false, want true")
	}
}
