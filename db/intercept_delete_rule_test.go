package db

import (
	"regexp"
	"testing"
)

// The built-in "Delete critical system directories" rule must block root and
// critical system paths but allow the sandbox's own scratch paths and names
// that only start with a critical directory name.
func TestDeleteCriticalSystemDirsInterceptPattern(t *testing.T) {
	re := regexp.MustCompile(deleteCriticalSystemDirsPattern)

	hit := []string{
		"rm /",
		"rm -f /",
		"rm -rf /",
		"rm /*",
		"rm /;ls",
		`rm "/"`,
		"rm / ; ls",
		"rm /etc",
		"rm -rf /etc",
		"rm /etc/passwd",
		"rm /bin/sh",
		"rm /usr/bin/x",
		"rm /boot/vmlinuz",
		"rm /var/log/syslog",
		"rm /lib/x",
		"rm /sys/x",
		"rm /proc/1/environ",
		"rm /dev/sda",
		"rm /sbin/init",
		"rm /root/.bashrc",
		"rm -rf /workspace /etc",
		"rm /etcetera /etc",
		"sudo rm -rf /usr/local/bin",
		`{"command":"rm /"}`,
		`{"command":"rm -f /"}`,
		`{"command":"rm -rf /"}`,
		`{"command":"rm /*"}`,
		`{"command":"rm /etc"}`,
		`{"command":"rm -rf /etc/passwd"}`,
		`{"command":"rm /usr/bin/x"}`,
		`{"command":"rm \"/\""}`,
		`{"command":"rm \"/etc\""}`,
		`{"command":"rm -rf /workspace /etc"}`,
		`{"command":"ls && rm /"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}

	miss := []string{
		"rm /workspace/testfile",
		"rm /tmp/x",
		"rm /home/exec/cache",
		"rm /etcetera_scratch",
		"rm /usr2/x",
		"rm foo.txt",
		"rm -rf build",
		"rm ./dir",
		"rm /workspace/testfile && rm /tmp/x",
		"rm /etcetera /usr2",
		"rmdir /workspace/x",
		"chmod 777 /etc/passwd",
		"perform /etc",
		`{"command":"rm /workspace/testfile"}`,
		`{"command":"rm /tmp/x"}`,
		`{"command":"rm -rf /tmp/cache"}`,
		`{"command":"rm /home/exec/cache"}`,
		`{"command":"rm /etcetera_scratch"}`,
		`{"command":"rm /usr2/x"}`,
		`{"command":"rm foo.txt"}`,
		`{"command":"rm -rf build"}`,
		`{"command":"rm ./dir"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The v8 seed upgrades a database that still has the old over-broad pattern,
// keeps operator edits and disabled state, never recreates a deleted row, and
// runs once.
func TestSeedDefaultInterceptRulesV8Upgrade(t *testing.T) {
	const name = "[built-in] Delete critical system directories"
	dsn := scratchDSN(t, "delete_rule_v8")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if d != nil {
			d.Close()
		}
	})
	readPattern := func() (string, bool) {
		t.Helper()
		var pattern string
		var enabled bool
		if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&pattern, &enabled); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return pattern, enabled
	}
	setPattern := func(pattern string, enabled bool) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, pattern, enabled, name); err != nil {
			t.Fatal(err)
		}
	}
	clearFlag := func() {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v8'`); err != nil {
			t.Fatal(err)
		}
	}
	seedV8 := func() {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV8(); err != nil {
			t.Fatal(err)
		}
	}

	// A fresh install gets the narrowed pattern directly.
	if pattern, enabled := readPattern(); pattern != deleteCriticalSystemDirsPattern || !enabled {
		t.Fatalf("fresh install: pattern=%q enabled=%v", pattern, enabled)
	}

	// An existing install with the old seed text is upgraded on Open.
	setPattern(oldDeleteCriticalSystemDirsPattern, true)
	clearFlag()
	d.Close()
	d = nil
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := readPattern(); pattern != deleteCriticalSystemDirsPattern || !enabled {
		t.Fatalf("upgraded install: pattern=%q enabled=%v", pattern, enabled)
	}

	// Once the flag is set, a later run does not rewrite an old row.
	setPattern(oldDeleteCriticalSystemDirsPattern, true)
	seedV8()
	if pattern, _ := readPattern(); pattern != oldDeleteCriticalSystemDirsPattern {
		t.Errorf("second run rewrote pattern: %q", pattern)
	}

	// Clearing the flag rewrites an old row again.
	clearFlag()
	seedV8()
	if pattern, _ := readPattern(); pattern != deleteCriticalSystemDirsPattern {
		t.Errorf("v8 did not rewrite old pattern: %q", pattern)
	}

	// An operator-edited rule is left alone.
	const edited = `(?i)operator-edit`
	setPattern(edited, true)
	clearFlag()
	seedV8()
	if pattern, _ := readPattern(); pattern != edited {
		t.Errorf("operator-edited pattern was rewritten: %q", pattern)
	}

	// A disabled rule gets the new text and stays disabled.
	setPattern(oldDeleteCriticalSystemDirsPattern, false)
	clearFlag()
	seedV8()
	if pattern, enabled := readPattern(); pattern != deleteCriticalSystemDirsPattern || enabled {
		t.Errorf("disabled rule: pattern=%q enabled=%v, want narrowed pattern and disabled", pattern, enabled)
	}

	// A deleted rule is not recreated.
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	clearFlag()
	seedV8()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("v8 recreated a deleted rule: %d rows", n)
	}
}
