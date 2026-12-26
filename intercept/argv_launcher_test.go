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
		// rlwrap -q/-s take a value; the command after it still matches.
		`rlwrap -q '()' rm -rf /tmp/x`,
		`rlwrap -s 100 rm -rf /tmp/x`,
		// screen -L takes no value, -Logfile takes the next word, and
		// -l is the login flag, distinct from the -ls listing mode.
		`screen -dm -L rm -rf /tmp/x`,
		`screen -dm -Logfile screen.log rm -rf /tmp/x`,
		`screen -l rm -rf /tmp/x`,
		// A listing or control word in an option value position is not
		// a mode: the command after it still matches.
		`screen -t -ls rm -rf /tmp/x`,
		`screen -S -X rm -rf /tmp/x`,
		// screen -X exec/screen really launch their operands.
		`screen -S work -X exec rm -rf /tmp/x`,
		`screen -S work -X screen rm -rf /tmp/x`,
		`screen -S work -X screen -t work rm -rf /tmp/x`,
		`screen -dmL rm -rf /tmp/x`,
		`screen -dmLogfile screen.log rm -rf /tmp/x`,
		`screen -S work -Xexec rm -rf /tmp/x`,
		`screen -S work -X exec !.!.! rm -rf /tmp/x`,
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
		// rlwrap -q/-s values and the -v version mode run nothing.
		`rlwrap -q rm printf ok`,
		`rlwrap -s rm printf ok`,
		`rlwrap -v rm`,
		// screen listing, wipe, query and remote-control operands are
		// filters or internal commands, not wrapped executables.
		`screen -ls rm`,
		`screen -list rm`,
		`screen -wipe rm`,
		`screen -S work -X echo rm`,
		`screen -Q echo rm`,
		`screen -S work -X exec printf rm`,
		// screen -L takes no value and -Logfile takes the next word,
		// so printf is the wrapped command in both of these.
		`screen -dm -L printf rm`,
		`screen -dm -Logfile rm printf ok`,
		`screen -Qecho rm`,
		`screen -S work -Xecho rm`,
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
