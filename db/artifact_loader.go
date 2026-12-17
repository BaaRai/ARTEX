package db

import "fmt"

// artifactLoaderCommand matches the text of a tool_input "command" value, with
// JSON escapes still in place. A newline inside the value is the two characters
// \ and n, and (?:[^"\\]|\\.)* consumes that pair, so a loader on the next line
// of a heredoc still matches. The pattern is not applied to a Write body or a
// fetched page: those have no "command" key.
//
// The rule cannot see inside a script file. python3 script.py that loads a
// pickle, and a .npmrc that exists only on disk, do not match.
const artifactLoaderCommand = `[{,]\s*"command"\s*:\s*"(?:[^"\\]|\\.)*`

func artifactLoaderPattern(token string) string {
	return `(?i)` + artifactLoaderCommand + token
}

// Unsafe deserialization of a file the target supplied. yaml.load and
// yaml.load_all with no Loader, or with SafeLoader/CSafeLoader, stay allowed.
// torch.load asks even with weights_only=True: that flag is not a guarantee the
// call is data.
var artifactDeserializerPattern = artifactLoaderPattern(
	`(?:` +
		`pickle\s*\.\s*loads?\s*\(|` +
		`\bUnpickler\b|` +
		`\b(?:joblib|dill|cloudpickle)\s*\.\s*loads?\s*\(|` +
		`\b(?:shelve|dbm)\s*\.\s*open\s*\(|` +
		`\bmarshal\s*\.\s*loads?\s*\(|` +
		`\btorch\s*\.\s*load\s*\(|` +
		`\byaml\s*\.\s*(?:unsafe_load|full_load)\s*\(|` +
		`\byaml\s*\.\s*load(?:_all)?\s*\(.{0,160}?Loader\s*=\s*(?:yaml\s*\.\s*)?(?-i:\bC?(?:Unsafe|Full)?Loader\b)|` +
		`\ballow_pickle\s*=\s*(?:True|true|1)\b|` +
		`\bread_pickle\s*\(|` +
		`(?:\\[nrt]|\b)(?:import\s+pickle\b|from\s+pickle\s+import\b|python3?\s+-m\s+pickle\b)` +
		`)`,
)

// A target tree placed on the Python import path runs sitecustomize, .pth and
// whatever else the interpreter imports at startup.
var artifactPythonStartupPattern = artifactLoaderPattern(
	`(?:(?:\\[nrt]|\b)(?:sitecustomize|usercustomize)\b|\bPYTHONPATH\s*=|\bsite\s*\.\s*addsitedir\s*\()`,
)

// Installing from the target: a local path, a git URL, or an index that is not
// the default. -I (--ignore-installed) is not an index flag. ~/ and a bare ~
// are home paths. ~= is a version operator (package~=2.31), not a path; the v7
// seed used ~/? and asked on that operator. A path is ./, ../, .\, ..\, a
// bare ".", ".[extra]", ".#egg", an absolute /dir or /dir/name, a file: URL,
// or a Windows drive. A dot that ends a segment also counts (sdk./pkg,
// sdk.\pkg): v7 matched it because \./ sits inside sdk./. A version dot
// (foo.bar, ==1.2.3) and a sentence period are not paths. A slash after a
// value flag (--prefix /opt) or a redirect (> /dev/null) is not the package.
// The command is seen with JSON escapes still in place, so one backslash in
// the command is two in the pattern.
func packageInstallPattern(tilde string) string {
	return packageInstallPatternPaths(tilde, `\./|\.\.\\`)
}

func packageInstallPatternPaths(tilde, paths string) string {
	return artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b.{0,240}?(?:` + paths + `|git\+|` + tilde + `|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
}

var oldArtifactPackageInstallPattern = packageInstallPattern(`~/?`)

// Go's regexp has no lookahead, so ~= is excluded by requiring ~ to start a
// path: ~/ or ~user/ , or a bare ~ at the end of a command token, including
// before a closing quote.
const pipPathTilde = `~(?:[A-Za-z0-9_.-]*/|[\s"'\\]|$)`

// A dot is a path when a space, a quote, or a path separator is in front of
// it, or when the dot ends a segment and a separator follows (sdk./pkg).
// That keeps foo.bar, ==1.2.3 and a sentence period (done.) off the rule.
// Quotes are included so pip install '.' and pip install '..' match.
// v9LocalInstallPaths is the text v9 stored. It missed a dot segment after a
// slash: subdir/../sdk. The v7 pattern matched that, because \./ sits inside
// ../. One backslash is not a separator. In the JSON text ">" is \u003e.
const v9LocalInstallPaths = `[\s"'\\]\.\.(?:/|\\\\|[\s"'\\#]|\[|$)|[\s"'\\]\.(?:/|\\\\|[\s"'\\#]|\[|$)|file:|[A-Za-z]:\\\\`

// v10LocalInstallPaths is the text v10 stored. It missed a dot that ends a
// segment and is followed by a separator: sdk./pkg. v7 matched that, because
// \./ sits inside sdk./. A version dot is not followed by a separator.
const v10LocalInstallPaths = v9LocalInstallPaths + `|/(?:\.\.|\.)(?:/|\\\\|[\s"'\\#]|\[|$)|\\\\(?:\.\.|\.)(?:/|\\\\|[\s"'\\#]|\[|$)`

const localInstallPaths = v10LocalInstallPaths + `|[A-Za-z0-9_~-](?:\.\.|\.)(?:/|\\\\)`

// Flags whose next word is a destination or a file, not the package. The
// absolute path is matched by walking tokens so --prefix /opt and > /dev/null
// are not installs, while pip install /tmp/sdk and pip install -e /tmp/sdk are.
const pipValueFlag = `(?:--(?:prefix|root|target|constraint|requirement|cache-dir|src|build|build-dir|find-links|index-url|extra-index-url|trusted-host|cert|client-cert|proxy|timeout|retries|config-settings|report|log|exists-action|upgrade-strategy|no-binary|only-binary|progress-bar|python|python-version|implementation|abi|platform|group|keyring-provider)|-[tcrb])`

func absoluteInstallWalk() string {
	// A backslash is not a separator. In the JSON text, ">" is \u003e, and
	// treating "\" as a gap turns that into a package named u003e plus /dev.
	skip := pipValueFlag + `[\s"']+[^\s"'\\]+`
	// Boolean flags and package names. Value flags are not here, so a walk
	// cannot treat --prefix as a flag and then take /opt as the package.
	safe := `(?:-(?:[adefghijklmnopqsu-zA-Z0-9]|[A-Za-z][A-Za-z0-9]+)|--(?:no-deps|user|upgrade|pre|dry-run|no-cache-dir|force-reinstall|ignore-installed|editable|verbose|quiet|no-input|disable-pip-version-check|isolated|prefer-binary|no-warn-script-location|use-pep517|no-use-pep517|compile|no-compile|break-system-packages)|[A-Za-z0-9_~.][A-Za-z0-9_~.=-]*)`
	abs := `/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+|[\s"'\\#]|$)`
	return `(?:[\s"']+(?:` + skip + `|` + safe + `)){0,12}[\s"']+` + abs
}

func packageInstallPatternAt(paths string) string {
	return artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b(?:.{0,240}?(?:` + paths + `|git\+|` + pipPathTilde + `|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` + absoluteInstallWalk() + `)|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
}

func currentPackageInstallPattern() string {
	return packageInstallPatternAt(localInstallPaths)
}

// v9ArtifactPackageInstallPattern is the install text seedDefaultInterceptRulesV9
// wrote. A database that already ran v9 still has it. v10 rewrites that text.
var v9ArtifactPackageInstallPattern = packageInstallPatternAt(v9LocalInstallPaths)

// v10ArtifactPackageInstallPattern is the install text seedDefaultInterceptRulesV10
// wrote. A database that already ran v10 still has it. v11 rewrites that text.
var v10ArtifactPackageInstallPattern = packageInstallPatternAt(v10LocalInstallPaths)

var artifactPackageInstallPattern = currentPackageInstallPattern()

// Helpers that run a program named by a file from the workspace.
var artifactCommandHelperPattern = artifactLoaderPattern(
	`(?:\bcredential_process\b|\bProxyCommand\b|(?-i:-o\s*ProxyCommand\b)|\bKUBECONFIG\s*=|\bkubectl\b.{0,200}?(?-i:--kubeconfig\b)|\bgit\s+config\b.{0,160}?\balias\.)`,
)

func (d *DB) seedDefaultInterceptRulesV7() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v7"); v == "done" {
		return nil
	}
	rules := []struct{ name, pattern, message string }{
		{
			name:    "[built-in] Unsafe deserialization",
			pattern: artifactDeserializerPattern,
			message: "Approval needed: this command deserializes a file or imports pickle. A target-supplied backup can run code when it is loaded. A script file is not read; approve only when you have read the command.",
		},
		{
			name:    "[built-in] Python import path from the workspace",
			pattern: artifactPythonStartupPattern,
			message: "Approval needed: this command puts a directory on Python's import path or imports sitecustomize. Code in that directory runs at interpreter startup.",
		},
		{
			name:    "[built-in] Install from a target path or index",
			pattern: artifactPackageInstallPattern,
			message: "Approval needed: this install takes a local path, a git URL, or an index other than the default. A package from the target can run code at install and after it. pip install of a named package from the default index is not this rule.",
		},
		{
			name:    "[built-in] Workspace command helper",
			pattern: artifactCommandHelperPattern,
			message: "Approval needed: this command can run a program named by a workspace file (credential_process, ProxyCommand, a kubeconfig, or a git alias).",
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 70, 'tool_input', 'regex', $2, 'ask', $3, true, 1800, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v7", "done")
}

// seedDefaultInterceptRulesV9 rewrites the install rule that v7 stored. The v7
// text asked on package~=2.31 and missed local paths other than ./ and .\.
// Fresh installs already get the corrected pattern from v7. A database that
// still has that v7 text is rewritten in place. A row the operator edited no
// longer equals that text and is left alone; a deleted row is not recreated.
// Main already uses v8 for the critical-directory rule, so this one rewrite is v9.
func (d *DB) seedDefaultInterceptRulesV9() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v9"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, oldArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v9", "done")
}

// seedDefaultInterceptRulesV10 rewrites the install rule that v9 stored. That
// text missed a dot segment after a slash (subdir/../sdk). Fresh installs, and
// a database that still has the v7 text, already get the corrected pattern from
// v7 and v9. A row the operator edited no longer equals the v9 text and is left
// alone. A deleted row is not recreated.
func (d *DB) seedDefaultInterceptRulesV10() error {
	if v, _, _ := d.GetSetting("wqnrlxptm_hcvjdsb_kuyfe_a8"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, v9ArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("wqnrlxptm_hcvjdsb_kuyfe_a8", "done")
}

// seedDefaultInterceptRulesV11 rewrites the install rule that v10 stored. That
// text missed a dot that ends a path segment (sdk./pkg). Fresh installs, and a
// database that still has the v7 or v9 text, already get the corrected pattern
// from v7, v9 and v10. A row the operator edited no longer equals the v10 text
// and is left alone. A deleted row is not recreated.
func (d *DB) seedDefaultInterceptRulesV11() error {
	if v, _, _ := d.GetSetting("nqwjclxpy_bhmvtda_korsf_s8"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, v10ArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("nqwjclxpy_bhmvtda_korsf_s8", "done")
}
