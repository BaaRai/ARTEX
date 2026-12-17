package sandbox

// pep_audit_test.go — Go↔Python parity tests for the PEP hash-chain
// verifier (PR5). The single source of truth is pep/rhodawk/proxy/audit.py;
// every test that matters cross-checks the Go implementation against
// `python3 -m rhodawk.proxy.audit --json` on the SAME ledger file:
//
//   - a real multi-plane ledger written by the Python AuditChainWriter must
//     verify identically (valid, entries, counts, manifests, tip_hash);
//   - a 1-byte edit at line 1, in a middle entry and in the final entry must
//     fail BOTH runtimes with the SAME 1-based failed_line;
//   - truncated JSON, a deleted middle line, reordered entries must fail
//     both (failed_line compared where Python's shape matches);
//   - a 0-byte ledger fails closed in Go (Python's "valid empty chain" is
//     deliberately NOT mirrored — see pep_audit.go's divergence note).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// pepModuleRoot returns the vendored pep/ directory (tests run with the
// package dir as cwd, so it is two levels up).
func pepModuleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "pep"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(root, "rhodawk", "proxy", "audit.py")); err != nil || fi.IsDir() {
		t.Skipf("vendored pep module not found at %s", root)
	}
	return root
}

// requirePython skips the cross-language tests when python3 is unavailable.
func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH: cross-language parity tests need it")
	}
}

// auditPythonVerify runs `python3 -m rhodawk.proxy.audit <path> --json` from
// the vendored pep/ module and returns the parsed CLI output. The CLI exits
// 0 on a valid chain and 1 on an invalid/tampered one (its contract), so
// exit 1 is expected whenever the caller checks invalid cases; anything
// beyond that (or unparseable output) fails the test.
func auditPythonVerify(t *testing.T, path string) map[string]any {
	t.Helper()
	pepRoot := pepModuleRoot(t)
	cmd := exec.Command("python3", "-m", "rhodawk.proxy.audit", path, "--json")
	cmd.Dir = pepRoot
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
			t.Fatalf("python audit verify failed: %v\nstderr: %s\nstdout: %s",
				err, errOut.String(), out.String())
		}
	}
	if out.Len() == 0 {
		t.Fatalf("python audit verify produced no JSON\nstderr: %s", errOut.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("python audit verify output is not JSON: %v (%s)", err, out.String())
	}
	return doc
}

// writePythonLedger writes a realistic multi-plane ledger with the vendored
// Python AuditChainWriter and returns its path.
func writePythonLedger(t *testing.T, dir string) string {
	t.Helper()
	requirePython(t)
	pepRoot := pepModuleRoot(t)
	script := `
import json, os, sys
sys.path.insert(0, ".")
from rhodawk.proxy.audit import AuditChainWriter
p = sys.argv[1]
w = AuditChainWriter(p, manifest_sha256="ab"*32, program_handle="stage1-parity", fsync=True)
w.boot(extra={"deployment": "stage1-parity", "planes": 3})
w.write("ALLOW", "GET allowed by scope", client_ip="172.29.0.9", method="GET",
        scheme="http", host="example.com", port=80, path="/index.html")
w.write("BLOCK", "DELETE denied by Gate 6", client_ip="172.29.0.9", method="DELETE",
        scheme="https", host="example.com", port=443, path="/admin")
w.write("ALLOW", "dns in scope", plane="dns", action="DNS_QUERY", host="example.com",
        extra={"qtype": "A", "answer": "93.184.216.34"})
w.write("BLOCK", "dns refused out of scope", plane="dns", action="DNS_BLOCK",
        host="iana.org", extra={"qtype": "A"})
w.write("ALLOW", "socks5 in scope", plane="l4", action="L4_ALLOW", host="example.com", port=80)
w.write("BLOCK", "socks5 blocked IMDS", plane="l4", action="L4_BLOCK",
        host="169.254.169.254", port=80, pinned_ip="169.254.169.254")
w.shutdown(extra={"reason": "parity-test"})
`
	cmd := exec.Command("python3", "-c", script, filepath.Join(dir, "audit_chain.jsonl"))
	cmd.Dir = pepRoot
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("python ledger writer failed: %v\nstderr: %s", err, errOut.String())
	}
	return filepath.Join(dir, "audit_chain.jsonl")
}

// tamperLines copies path and applies one 1-byte replacement to one 1-based
// line. first=true replaces only the first occurrence IN THAT LINE.
func tamperLines(t *testing.T, path string, lineNo int, old, new string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	if lineNo < 1 || lineNo > len(lines) || !strings.Contains(lines[lineNo-1], old) {
		t.Fatalf("cannot tamper line %d with %q (file has %d lines)", lineNo, old, len(lines))
	}
	lines[lineNo-1] = strings.Replace(lines[lineNo-1], old, new, 1)
	out := filepath.Join(filepath.Dir(path), fmt.Sprintf("tampered-%d.jsonl", lineNo))
	if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPEPAuditCanonicalJSONMatchesPython pins pyCanonicalJSON to Python's
// json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
// byte-for-byte over the value shapes audit entries carry — including the
// \b/\f escapes where encoding/json would diverge, floats in repr form, and
// sorted nested keys.
func TestPEPAuditCanonicalJSONMatchesPython(t *testing.T) {
	requirePython(t)
	pepRoot := pepModuleRoot(t)
	cases := []string{
		`{"b":1,"a":2}`,
		`{"z":{"k":true,"j":null},"y":[1,2,3]}`,
		`{"s":"quote\" back\\ slash","c":"tab\tnl\n"}`,
		`{"bs":"\b","ff":"\f"}`,
		`{"ctl":"\u0001\u001f","del":"\u007f"}`,
		`{"uni":"héllo wörld ☃"}`,
		`{"html":"<b>&</b>"}`,
		`{"f1":1765941234.5678901,"f2":0.1,"f3":-3.0,"f4":1e21}`,
		`{"i1":5,"i2":-12,"big":9007199254740993}`,
		`{}`,
		`[]`,
		`{"empty":{},"list":[],"n":null}`,
		`{"reason":"curr_hash mismatch — entry was modified","arrow":"→"}`,
	}
	for _, src := range cases {
		// Python: load the sample and re-dump it canonically.
		tmp := t.TempDir()
		sample := filepath.Join(tmp, "sample.json")
		if err := os.WriteFile(sample, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		py := exec.Command("python3", "-c",
			`import json,sys; print(json.dumps(json.load(open(sys.argv[1])), sort_keys=True, separators=(",",":"), ensure_ascii=False), end="")`,
			sample)
		py.Dir = pepRoot
		want, err := py.Output()
		if err != nil {
			t.Fatalf("python dumps failed for %s: %v", src, err)
		}
		// Go: decode with UseNumber (the verifier's discipline) and render.
		dec := json.NewDecoder(strings.NewReader(src))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("go decode failed for %s: %v", src, err)
		}
		got := pyCanonicalJSON(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("pyCanonicalJSON mismatch for %s:\n  go:  %q\n  py:  %q", src, got, want)
		}
	}
}

// TestPEPAuditGoPythonParityMultiPlane: a real multi-plane ledger written by
// the Python AuditChainWriter verifies identically in Go and Python.
func TestPEPAuditGoPythonParityMultiPlane(t *testing.T) {
	dir := t.TempDir()
	path := writePythonLedger(t, dir)

	py := auditPythonVerify(t, path)
	if py["valid"] != true {
		t.Fatalf("python says the fresh ledger is not valid: %v", py)
	}
	goRes := mustVerifyFile(t, path)
	if !goRes.Valid {
		t.Fatalf("go verifier rejected the Python-written ledger: %s (line %v)",
			goRes.Error, goRes.FailedLine)
	}

	// entries
	pyEntries := int(py["total_entries"].(float64))
	if goRes.Entries != pyEntries {
		t.Fatalf("entries: go=%d python=%v", goRes.Entries, pyEntries)
	}
	// counts (python dict -> go map)
	pyCounts := map[string]int{}
	for k, v := range py["counts"].(map[string]any) {
		pyCounts[k] = int(v.(float64))
	}
	if !reflect.DeepEqual(goRes.Counts, pyCounts) {
		t.Fatalf("counts: go=%v python=%v", goRes.Counts, pyCounts)
	}
	// tip hash
	if goRes.TipHash != py["tip_hash"].(string) {
		t.Fatalf("tip_hash: go=%s python=%s", goRes.TipHash, py["tip_hash"])
	}
	// manifest hashes, first-appearance order preserved
	var pyManifests []string
	for _, m := range py["manifest_sha256s"].([]any) {
		pyManifests = append(pyManifests, m.(string))
	}
	if !reflect.DeepEqual(goRes.ManifestSHA256s, pyManifests) {
		t.Fatalf("manifest_sha256s: go=%v python=%v", goRes.ManifestSHA256s, pyManifests)
	}
	if goRes.FailedLine != nil || goRes.Error != "" {
		t.Fatalf("valid result carries failure info: %v %q", goRes.FailedLine, goRes.Error)
	}
	// the fixed expectations of the staged ledger (8 entries, all decisions)
	if goRes.Entries != 8 {
		t.Fatalf("expected the 8-entry multi-plane ledger, got %d", goRes.Entries)
	}
	wantCounts := map[string]int{"BOOT": 1, "ALLOW": 3, "BLOCK": 3, "SHUTDOWN": 1}
	if !reflect.DeepEqual(goRes.Counts, wantCounts) {
		t.Fatalf("counts = %v, want %v", goRes.Counts, wantCounts)
	}
}

// TestPEPAuditTamperOneByteFailsGoAndPython: a 1-byte edit at line 1, a
// middle entry and the final entry fails BOTH runtimes with the SAME
// 1-based failed_line.
func TestPEPAuditTamperOneByteFailsGoAndPython(t *testing.T) {
	dir := t.TempDir()
	path := writePythonLedger(t, dir)
	cases := []struct {
		name string
		line int
		old  string
		new  string
	}{
		{"first line BOOT->B00T", 1, `"BOOT"`, `"B00T"`},
		{"middle entry host byte", 5, `"iana.org"`, `"iana.orh"`},
		{"final entry reason byte", 8, `"parity-test"`, `"parity-te5t"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tamperLines(t, path, tc.line, tc.old, tc.new)
			py := auditPythonVerify(t, tampered)
			goRes := mustVerifyFile(t, tampered)
			if goRes.Valid || py["valid"] != false {
				t.Fatalf("tamper accepted: go=%v python=%v", goRes.Valid, py["valid"])
			}
			var pyLine any = py["failed_line"]
			if goRes.FailedLine == nil {
				t.Fatalf("go failed_line is null, python=%v (error=%s)", pyLine, goRes.Error)
			}
			if want := tc.line; *goRes.FailedLine != want {
				t.Fatalf("go failed_line=%d, want %d (error=%s)", *goRes.FailedLine, want, goRes.Error)
			}
			if int(pyLine.(float64)) != *goRes.FailedLine {
				t.Fatalf("failed_line diverges: go=%d python=%v",
					*goRes.FailedLine, pyLine)
			}
		})
	}
}

// TestPEPAuditCorruptionFailsClosedGoAndPython: truncated JSON, a deleted
// middle line and reordered entries fail both runtimes with matching
// failed_line (null for malformed JSON, exactly like Python's ValueError
// branch); a 0-byte file fails closed in Go only.
func TestPEPAuditCorruptionFailsClosedGoAndPython(t *testing.T) {
	dir := t.TempDir()
	path := writePythonLedger(t, dir)

	t.Run("truncated JSON line", func(t *testing.T) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		lines[3] = `{"seq":4,"ts":` // mid-JSON cut, line 4
		out := filepath.Join(dir, "truncated.jsonl")
		if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		py := auditPythonVerify(t, out)
		goRes := mustVerifyFile(t, out)
		if goRes.Valid || py["valid"] != false {
			t.Fatalf("truncated ledger accepted: go=%v python=%v", goRes.Valid, py["valid"])
		}
		if goRes.FailedLine != nil || py["failed_line"] != nil {
			t.Fatalf("malformed JSON must leave failed_line null: go=%v python=%v",
				goRes.FailedLine, py["failed_line"])
		}
		if !strings.HasPrefix(goRes.Error, "malformed JSON on line 4:") {
			t.Fatalf("go error %q does not name line 4", goRes.Error)
		}
	})

	t.Run("deleted middle line", func(t *testing.T) {
		raw, _ := os.ReadFile(path)
		lines := strings.Split(string(raw), "\n")
		out := filepath.Join(dir, "deleted.jsonl")
		deleted := append(append([]string{}, lines[:4]...), lines[5:]...) // drop line 5
		if err := os.WriteFile(out, []byte(strings.Join(deleted, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		py := auditPythonVerify(t, out)
		goRes := mustVerifyFile(t, out)
		if goRes.Valid || py["valid"] != false {
			t.Fatalf("deleted-line ledger accepted: go=%v python=%v", goRes.Valid, py["valid"])
		}
		if int(py["failed_line"].(float64)) != *goRes.FailedLine {
			t.Fatalf("failed_line diverges: go=%d python=%v",
				*goRes.FailedLine, py["failed_line"])
		}
	})

	t.Run("reordered entries", func(t *testing.T) {
		raw, _ := os.ReadFile(path)
		lines := strings.Split(string(raw), "\n")
		lines[1], lines[2] = lines[2], lines[1] // swap entries 2 and 3
		out := filepath.Join(dir, "reordered.jsonl")
		if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		py := auditPythonVerify(t, out)
		goRes := mustVerifyFile(t, out)
		if goRes.Valid || py["valid"] != false {
			t.Fatalf("reordered ledger accepted: go=%v python=%v", goRes.Valid, py["valid"])
		}
		if int(py["failed_line"].(float64)) != *goRes.FailedLine {
			t.Fatalf("failed_line diverges: go=%d python=%v",
				*goRes.FailedLine, py["failed_line"])
		}
	})

	t.Run("zero-byte ledger fails closed in Go", func(t *testing.T) {
		empty := filepath.Join(dir, "empty.jsonl")
		if err := os.WriteFile(empty, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		goRes := mustVerifyFile(t, empty)
		if goRes.Valid || goRes.Tampered != true || goRes.Status != "tampered" {
			t.Fatalf("0-byte ledger must fail closed: %+v", goRes)
		}
		if goRes.Entries != 0 || goRes.Error == "" {
			t.Fatalf("0-byte result shape wrong: %+v", goRes)
		}
		// Python treats an empty chain as valid — the documented divergence;
		// do NOT compare against Python here (pep_audit.go file comment).
	})
}

// TestPEPAuditMissingFileIsErrNotExist: a missing ledger is an ERROR the
// caller can classify (the endpoint answers 404), not a valid result.
func TestPEPAuditMissingFileIsErrNotExist(t *testing.T) {
	_, err := VerifyAuditChainFile(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err == nil {
		t.Fatal("missing ledger must return an error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error must wrap os.ErrNotExist: %v", err)
	}
}

// TestPEPAuditStructuralChecks: the verifier's per-entry checks (unknown
// plane, seq restart, broken prev_hash, non-object line) fail with the exact
// 1-based failed_line and Python-shaped error text — Go-side, on hand-built
// ledgers where the Python CLI's own errors are pinned by the tamper tests.
func TestPEPAuditStructuralChecks(t *testing.T) {
	validLine := func(seq int, prev string) string {
		e := map[string]any{
			"seq":       json.Number(fmt.Sprint(seq)),
			"ts":        json.Number("1765941234.5"),
			"decision":  "ALLOW",
			"plane":     "http",
			"prev_hash": prev,
			"extra":     map[string]any{},
		}
		e["curr_hash"] = computeAuditEntryHash(e)
		raw, _ := json.Marshal(e)
		return string(raw)
	}
	genesis := AuditGenesisHash
	l1 := validLine(1, genesis)
	h1 := hashOfLine(t, l1)
	l2 := validLine(2, h1)
	h2 := hashOfLine(t, l2)
	l3 := validLine(3, h2)
	h3 := hashOfLine(t, l3)

	write := func(t *testing.T, lines []string) string {
		p := filepath.Join(t.TempDir(), "chain.jsonl")
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	expectFail := func(t *testing.T, p string, wantLine int, wantErrPrefix string) {
		res := mustVerifyFile(t, p)
		if res.Valid {
			t.Fatalf("expected failure, got valid: %+v", res)
		}
		if res.FailedLine == nil || *res.FailedLine != wantLine {
			t.Fatalf("failed_line=%v, want %d (error=%s)", res.FailedLine, wantLine, res.Error)
		}
		if !strings.HasPrefix(res.Error, wantErrPrefix) {
			t.Fatalf("error %q does not start with %q", res.Error, wantErrPrefix)
		}
	}

	t.Run("unknown plane", func(t *testing.T) {
		bad := strings.Replace(l1, `"plane":"http"`, `"plane":"smtp"`, 1)
		bad = fixHash(t, bad)
		expectFail(t, write(t, []string{bad, l2, l3}), 1, "line 1: unknown plane 'smtp'")
	})
	t.Run("seq restart", func(t *testing.T) {
		bad := strings.Replace(l2, `"seq":2`, `"seq":9`, 1)
		bad = fixHash(t, bad)
		expectFail(t, write(t, []string{l1, bad, l3}), 2, "line 2: seq 9 != expected 2")
	})
	t.Run("broken prev_hash", func(t *testing.T) {
		bad := strings.Replace(l2, `"prev_hash":"`+h1+`"`, `"prev_hash":"`+strings.Repeat("f", 64)+`"`, 1)
		bad = fixHash(t, bad)
		expectFail(t, write(t, []string{l1, bad, l3}), 2, "line 2: prev_hash does not chain")
	})
	t.Run("non-object line", func(t *testing.T) {
		expectFail(t, write(t, []string{l1, `["not","an","object"]`, l3}), 2, "line 2: entry is not a JSON object")
	})
	t.Run("valid three-line chain", func(t *testing.T) {
		res := mustVerifyFile(t, write(t, []string{l1, l2, l3}))
		if !res.Valid || res.Entries != 3 || res.TipHash != h3 {
			t.Fatalf("valid chain rejected: %+v (h3=%s)", res, h3)
		}
		if res.Counts["ALLOW"] != 3 {
			t.Fatalf("counts = %v, want 3 ALLOW", res.Counts)
		}
	})
}

// mustVerifyFile is the test-facing wrapper with fail-on-error semantics.
func mustVerifyFile(t *testing.T, path string) AuditVerifyResult {
	t.Helper()
	res, err := VerifyAuditChainFile(path)
	if err != nil {
		t.Fatalf("VerifyAuditChainFile(%s): %v", path, err)
	}
	return res
}

func hashOfLine(t *testing.T, line string) string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	return computeAuditEntryHash(obj)
}

// fixHash recomputes curr_hash after an edit so ONLY the targeted check
// fails (e.g. the plane check), not the hash check.
func fixHash(t *testing.T, line string) string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	obj["curr_hash"] = computeAuditEntryHash(obj)
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
