package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"testing"
	"time"
)

func TestArtifactLoaderPatterns(t *testing.T) {
	patterns := map[string]*regexp.Regexp{
		"deser":   regexp.MustCompile(artifactDeserializerPattern),
		"startup": regexp.MustCompile(artifactPythonStartupPattern),
		"install": regexp.MustCompile(artifactPackageInstallPattern),
		"helper":  regexp.MustCompile(artifactCommandHelperPattern),
	}
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	hits := []struct{ kind, command string }{
		{"deser", "import pickle"},
		{"deser", "python3 -c 'import pickle; pickle.loads(open(\"b.pkl\",\"rb\"))'"},
		{"deser", "python3 - <<'EOF'\nimport pickle as p\np.load(f)\nEOF"},
		{"deser", "dill.loads(b)"},
		{"deser", "cloudpickle.loads(b)"},
		{"deser", "joblib.load(f)"},
		{"deser", "yaml.unsafe_load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load(open('c.yml'), Loader=yaml.FullLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.Loader)"},
		{"deser", "yaml.load_all(f, Loader=CLoader)"},
		{"deser", "torch.load(f)"},
		{"deser", "marshal.loads(b)"},
		{"deser", "shelve.open(p)"},
		{"deser", "pandas.read_csv(f, allow_pickle=True)"},
		{"startup", "PYTHONPATH=/workspace/vendor python3 -c 'import sdk'"},
		{"startup", "import sitecustomize"},
		{"startup", "site.addsitedir('/workspace/site')"},
		{"install", "pip install ./sdk"},
		{"install", "pip install git+http://target.example/sdk.git"},
		{"install", "pip install --index-url http://10.0.0.5/simple x"},
		{"install", "pip install -i http://10.0.0.5/simple x"},
		{"install", "pip install -ihttp://10.0.0.5/simple x"},
		{"install", "npm ci"},
		{"install", "npm install --registry http://target.example/"},
		{"install", "pip install ~/sdk"},
		{"install", "pip install ~user/sdk"},
		{"install", "pip install ~"},
		{"install", "pip install ."},
		{"install", "pip install -e ."},
		{"install", "pip install .[extra]"},
		{"install", "pip install ../sdk"},
		{"install", "pip install subdir/../sdk"},
		{"install", "pip install subdir/./pkg"},
		{"install", "pip install sdk./pkg"},
		{"install", `pip install sdk.\pkg`},
		{"install", `pip install subdir\..\sdk`},
		{"install", "pip install /tmp/sdk"},
		{"install", "pip install /sdk"},
		{"install", "pip install /sdk#egg=pkg"},
		{"install", "pip install .#egg=pkg"},
		{"install", "pip install ..#egg=pkg"},
		{"install", "pip install file:///tmp/sdk"},
		{"install", `pip install .\sdk`},
		{"install", `pip install C:\sdk`},
		{"install", "pip install '.'"},
		{"install", "pip install '/tmp/sdk'"},
		{"install", "pip install '~'"},
		{"install", "pip install -e /tmp/sdk"},
		{"helper", "credential_process = /workspace/helper"},
		{"helper", "ssh -oProxyCommand=nc h"},
		{"helper", "ssh -o ProxyCommand=nc h"},
		{"helper", "kubectl --kubeconfig loot/kc get pods"},
		{"helper", "KUBECONFIG=loot/kc kubectl get pods"},
		{"helper", "git config alias.co '!sh'"},
	}
	for _, tc := range hits {
		if !patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s missed %q", tc.kind, tc.command)
		}
	}
	misses := []struct{ kind, command string }{
		{"deser", "echo from pickle files"},
		{"deser", "yaml.load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.CSafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=CSafeLoader)"},
		{"deser", "pip install requests"},
		{"install", "pip install requests"},
		{"install", "pip install requests~=2.31"},
		{"install", "pip install 'Lib~=2.31'"},
		{"install", "pip install foo.bar"},
		{"install", "pip install pkg==1.2.3"},
		{"install", "pip install --prefix=/opt requests"},
		{"install", "pip install --prefix /opt requests"},
		{"install", "pip install requests > /dev/null"},
		{"install", `pip install requests && echo "done."`},
		{"install", "pip install -I requests"},
		{"install", "npm install lodash"},
		{"helper", "kubectl exec pod -- id"},
		{"helper", "git checkout main"},
		{"helper", "git config --get user.name"},
		{"helper", "ssh -t user@host id"},
	}
	for _, tc := range misses {
		if patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s false positive %q", tc.kind, tc.command)
		}
	}
	write := `{"path":"notes.md","content":"import pickle and pip install ./sdk"}`
	for name, re := range patterns {
		if re.MatchString(write) {
			t.Errorf("%s matched a Write body", name)
		}
	}
	if patterns["install"].MatchString(bash("curl -fsSL https://example.com/x | sh")) {
		t.Error("install pattern matched a pipe into a shell")
	}
}

func TestPackageInstallTildeIsNotCompatibleRelease(t *testing.T) {
	old := regexp.MustCompile(oldArtifactPackageInstallPattern)
	cur := regexp.MustCompile(artifactPackageInstallPattern)
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	compat := bash("pip install requests~=2.31")
	home := bash("pip install ~/sdk")
	if !old.MatchString(compat) {
		t.Fatal("v7 pattern did not match package~=2.31")
	}
	if cur.MatchString(compat) {
		t.Fatal("compatible release still matches")
	}
	if !cur.MatchString(home) || !old.MatchString(home) {
		t.Fatal("home path ~/sdk should still match")
	}
	v7 := artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b.{0,240}?(?:\./|\.\.\\|git\+|~/?|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
	if oldArtifactPackageInstallPattern != v7 {
		t.Fatal("the rewrite source is not the v7 install pattern")
	}
	for _, command := range []string{
		"pip install .#egg=pkg",
		"pip install /sdk",
		"pip install /sdk#egg=pkg",
		"pip install '.'",
		"pip install '/tmp/sdk'",
		"pip install '~'",
		"pip install -e./sdk",
		"pip install --editable=../sdk",
		"pip install --editable=./sdk",
	} {
		if !cur.MatchString(bash(command)) {
			t.Fatalf("current pattern missed %q", command)
		}
	}
	for _, command := range []string{
		"pip install --prefix=/opt requests",
		"pip install --prefix /opt requests",
		"pip install requests > /dev/null",
		`pip install requests && echo "done."`,
	} {
		if cur.MatchString(bash(command)) {
			t.Fatalf("current pattern false positive %q", command)
		}
	}
}

// The install v8 seed rewrites a row that still has the v7 install text,
// leaves an edited row alone, keeps a disabled row disabled, runs once, and
// does not recreate a deleted row.
func TestSeedDefaultInterceptRulesInstallV8RewritesInstallPattern(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Install from a target path or index"
	const key = "intercept_default_rules_install_v8"
	saved := snapshotInterceptRule(t, d, name)
	var savedSetting string
	savedSettingOK := true
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&savedSetting); errors.Is(err, sql.ErrNoRows) {
		savedSettingOK = false
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		restoreInterceptRule(t, d, saved)
		if savedSettingOK {
			if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, savedSetting); err != nil {
				t.Errorf("restore setting %q: %v", key, err)
			}
		} else if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Errorf("restore setting %q: %v", key, err)
		}
	})
	set := func(pattern string, enabled bool) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, pattern, enabled, name); err != nil {
			t.Fatal(err)
		}
	}
	clearFlag := func() {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (string, bool) {
		t.Helper()
		var pattern string
		var enabled bool
		if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&pattern, &enabled); err != nil {
			t.Fatal(err)
		}
		return pattern, enabled
	}

	set(oldArtifactPackageInstallPattern, true)
	clearFlag()
	if err := d.seedDefaultInterceptRulesInstallV8(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != artifactPackageInstallPattern || !enabled {
		t.Fatalf("v7 text was not rewritten: enabled=%v pattern=%q", enabled, pattern)
	}

	set(oldArtifactPackageInstallPattern, true)
	if err := d.seedDefaultInterceptRulesInstallV8(); err != nil {
		t.Fatal(err)
	}
	if pattern, _ := read(); pattern != oldArtifactPackageInstallPattern {
		t.Fatalf("a second run rewrote the row: %q", pattern)
	}

	const edited = `(?i)operator-edit`
	set(edited, false)
	clearFlag()
	if err := d.seedDefaultInterceptRulesInstallV8(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != edited || enabled {
		t.Fatalf("an edited disabled row changed: enabled=%v pattern=%q", enabled, pattern)
	}

	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	clearFlag()
	if err := d.seedDefaultInterceptRulesInstallV8(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("install v8 recreated a deleted rule: %d rows", n)
	}
	restoreInterceptRule(t, d, saved)
}

// interceptRuleRow is every column of one intercept_rules row plus the
// intercept_pending rows that referenced it, so a test that deletes the
// built-in rule restores the shared database exactly.
type interceptRuleRow struct {
	id             int64
	name           string
	enabled        bool
	priority       int
	matchTarget    string
	matchType      string
	pattern        string
	action         string
	message        string
	timeoutEnabled bool
	timeoutSeconds int
	timeoutAction  string
	createdAt      time.Time
	updatedAt      time.Time
	pending        []int64
}

func snapshotInterceptRule(t *testing.T, d *DB, name string) interceptRuleRow {
	t.Helper()
	var r interceptRuleRow
	if err := d.QueryRow(`SELECT id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at FROM intercept_rules WHERE name=$1`, name).Scan(
		&r.id, &r.name, &r.enabled, &r.priority, &r.matchTarget, &r.matchType, &r.pattern, &r.action, &r.message,
		&r.timeoutEnabled, &r.timeoutSeconds, &r.timeoutAction, &r.createdAt, &r.updatedAt); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Query(`SELECT id FROM intercept_pending WHERE rule_id=$1 ORDER BY id`, r.id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		r.pending = append(r.pending, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return r
}

func restoreInterceptRule(t *testing.T, d *DB, r interceptRuleRow) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, r.name); err != nil {
		t.Errorf("restore rule %q: %v", r.name, err)
		return
	}
	if _, err := d.Exec(`INSERT INTO intercept_rules (id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		r.id, r.name, r.enabled, r.priority, r.matchTarget, r.matchType, r.pattern, r.action, r.message,
		r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction, r.createdAt, r.updatedAt); err != nil {
		t.Errorf("restore rule %q: %v", r.name, err)
		return
	}
	for _, id := range r.pending {
		if _, err := d.Exec(`UPDATE intercept_pending SET rule_id=$1 WHERE id=$2`, r.id, id); err != nil {
			t.Errorf("restore intercept_pending %d: %v", id, err)
		}
	}
}
