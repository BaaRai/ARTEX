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
// or a Windows drive. A version dot (foo.bar, ==1.2.3) is not a path. The command is seen
// with JSON escapes still in place, so one backslash in the command is two in
// the pattern.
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
// path: ~/ or ~user/ , or a bare ~ at the end of a command token.
const pipPathTilde = `~(?:[A-Za-z0-9_.-]*/|[\s"\\]|$)`

// v8 widened the home-path match and still only knew ./ and .\.
var v8ArtifactPackageInstallPattern = packageInstallPattern(pipPathTilde)

// v9 added ../, a bare ".", ".[extra]", /dir/name, file: and a drive letter.
const localInstallPathsV9 = `\./|\.\./|\.\\\\|\.\.\\\\|\.(?:[\s"\\]|\[)|(?:[\s"\\])/[A-Za-z0-9._~-]+/|file:|[A-Za-z]:\\\\`

var v9ArtifactPackageInstallPattern = packageInstallPatternPaths(pipPathTilde, localInstallPathsV9)

// .#egg and a one-segment absolute path (/sdk, /sdk#egg) are local installs too.
const localInstallPaths = `\./|\.\./|\.\\\\|\.\.\\\\|\.(?:[\s"\\#]|\[)|(?:[\s"\\])/[A-Za-z0-9._~-]+(?:/|[\s"\\#]|$)|file:|[A-Za-z]:\\\\`

var artifactPackageInstallPattern = packageInstallPatternPaths(pipPathTilde, localInstallPaths)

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

// seedDefaultInterceptRulesV8 stops the install rule from treating pip's
// compatible-release operator as a home path. Fresh installs already get the
// corrected pattern from v7. A database that stored the v7 seed is rewritten
// in place. A row the operator edited no longer equals that seed and is left
// alone; a deleted row is not recreated.
func (d *DB) seedDefaultInterceptRulesV8() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v8"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, oldArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v8", "done")
}

// seedDefaultInterceptRulesV9 makes the install rule see local paths other
// than ./ and .\. Fresh installs already get that pattern from v7. A database
// that stored the v8 seed is rewritten in place. A row the operator edited no
// longer equals that seed and is left alone; a deleted row is not recreated.
func (d *DB) seedDefaultInterceptRulesV9() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v9"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, v8ArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v9", "done")
}

// seedDefaultInterceptRulesV10 makes the install rule see ".#egg" and a
// one-segment absolute path. Fresh installs already get that pattern from v7.
// A database that stored the v9 seed is rewritten in place. A row the operator
// edited no longer equals that seed and is left alone; a deleted row is not
// recreated.
func (d *DB) seedDefaultInterceptRulesV10() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v10"); v == "done" {
		return nil
	}
	const name = "[built-in] Install from a target path or index"
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3`,
		artifactPackageInstallPattern, name, v9ArtifactPackageInstallPattern); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v10", "done")
}
