package sandbox

// pep_audit.go — Go counterpart of pep/rhodawk/proxy/audit.py's
// verify_audit_chain (PR5). The PEP appends every 3-plane decision to a
// JSONL hash chain where each entry's curr_hash is
// sha256(canonical_json(entry_without_curr_hash)) and prev_hash is the
// previous entry's curr_hash (genesis prev_hash = "0"*64). This file
// verifies such ledgers with BYTE-FOR-BYTE parity to Python so the artex
// API server (GET /api/audit/{task}/verify) and the Python PEP always agree
// on valid: true / valid: false, tip_hash and per-decision counts.
//
// Parity notes (the two canonical-JSON subtleties pep_manifest.go documents
// apply here too, plus two ledger-specific ones):
//
//  1. Python's json.dumps(ensure_ascii=False) escapes only `"` and `\` and
//     the C0 controls, with short forms for \b \f \n \r \t and \u00xx
//     (lowercase hex) for the rest. Go's encoding/json instead emits
//     \u0008 / \u000c for \b / \f and always escapes U+2028/U+2029, so
//     hashing through encoding/json could disagree with Python on entries
//     containing those bytes. pyCanonicalJSON below reimplements Python's
//     exact escaping instead of reusing pep_manifest.go's canonicalJSON.
//  2. Numbers must keep their literal bytes: the ledger is written by
//     Python, whose repr(float) form (ts) is already the shortest
//     round-tripping decimal — parsing with json.Decoder.UseNumber and
//     re-emitting json.Number verbatim reproduces Python's own output
//     byte-for-byte. encoding/json's float64 marshaling would round-trip
//     the same digits today but has no contract to keep doing so.
//  3. Error strings mirror audit.py verbatim (including the U+2026 and
//     U+2014 characters), so an operator sees the same message from either
//     implementation. Python's JSONDecodeError text itself is runtime
//     specific; malformed lines carry the line number in `error` and leave
//     `failed_line` null exactly like Python's ValueError branch.
//
// Deliberate divergence (fail closed, mandated by the Stage 1 contract):
// Python treats a 0-byte (or absent) ledger as a valid empty chain. The Go
// verifier reports os.ErrNotExist for an absent file and valid: false for a
// ledger with zero entries — a PEP that never wrote its BOOT entry must
// never verify clean.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// AuditGenesisHash mirrors audit.py AUDIT_GENESIS_HASH.
const AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditPlanes mirrors audit.py AUDIT_PLANES (order matters for the error
// string, which renders Python's tuple repr).
var auditPlanes = [...]string{"http", "dns", "l4"}

// AuditVerifyResult is the verification outcome, JSON-shaped for the
// /api/audit/{task}/verify payload (tampered is true whenever valid is
// false; failed_line is a 1-based line number or null).
type AuditVerifyResult struct {
	Valid           bool           `json:"valid"`
	Tampered        bool           `json:"tampered"`
	Status          string         `json:"status"`
	Entries         int            `json:"entries"`
	Counts          map[string]int `json:"counts"`
	ManifestSHA256s []string       `json:"manifest_sha256s"`
	TipHash         string         `json:"tip_hash"`
	FailedLine      *int           `json:"failed_line"`
	Error           string         `json:"error"`
}

// auditInvalid builds a fail-closed result in the shape Python returns.
func auditInvalid(total int, counts map[string]int, tip string, manifests []string, msg string, lineNo int) AuditVerifyResult {
	res := AuditVerifyResult{
		Valid:           false,
		Tampered:        true,
		Status:          "tampered",
		Entries:         total,
		Counts:          counts,
		ManifestSHA256s: manifests,
		TipHash:         tip,
		Error:           msg,
	}
	if lineNo > 0 {
		res.FailedLine = &lineNo
	}
	if res.Counts == nil {
		res.Counts = map[string]int{}
	}
	if res.ManifestSHA256s == nil {
		res.ManifestSHA256s = []string{}
	}
	return res
}

// auditValid builds the success result.
func auditValid(total int, counts map[string]int, tip string, manifests []string) AuditVerifyResult {
	if counts == nil {
		counts = map[string]int{}
	}
	if manifests == nil {
		manifests = []string{}
	}
	return AuditVerifyResult{
		Valid:           true,
		Tampered:        false,
		Status:          "valid",
		Entries:         total,
		Counts:          counts,
		ManifestSHA256s: manifests,
		TipHash:         tip,
	}
}

// VerifyAuditChainFile verifies the ledger at path. A file that cannot be
// opened returns (zero result, error); the caller can distinguish a missing
// ledger via errors.Is(err, os.ErrNotExist). Ledger contents that fail
// verification are a RESULT (valid: false), not an error.
func VerifyAuditChainFile(path string) (AuditVerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("pep audit ledger: %w", err)
	}
	defer f.Close()
	return VerifyAuditChainReader(f), nil
}

// VerifyAuditChainReader verifies a hash-chained audit ledger read from r,
// with the same semantics as pep/rhodawk/proxy/audit.py verify_audit_chain:
// Python reads and parses ALL lines first (a malformed line anywhere fails
// the whole chain with failed_line null, like its ValueError branch, even
// when an earlier line would also fail a hash check), then walks the
// entries checking — in Python's order — object-ness, plane, seq numbering,
// prev_hash linkage and curr_hash. Zero entries fails closed (see the
// divergence note in the file comment).
func VerifyAuditChainReader(r io.Reader) AuditVerifyResult {
	type entry struct {
		line int
		val  map[string]any // nil marks a parsed, non-object JSON value
	}
	entries := make([]entry, 0, 64)
	br := bufio.NewReaderSize(r, 64*1024)
	lineNo := 0
	for {
		rawLine, rerr := br.ReadString('\n')
		if len(rawLine) == 0 && rerr != nil {
			if rerr == io.EOF {
				break
			}
			return auditInvalid(0, nil, AuditGenesisHash, nil,
				fmt.Sprintf("malformed JSON on line %d: %v", lineNo+1, rerr), 0)
		}
		lineNo++
		line := strings.TrimSpace(rawLine)
		if line == "" {
			if rerr == io.EOF {
				break
			}
			continue // tolerate blank lines, like Python's strip + skip
		}
		var raw any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		derr := dec.Decode(&raw)
		if derr == nil {
			// Python's json.loads refuses trailing data ("Extra data"): a
			// second decode must hit EOF for the line to be well-formed.
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				derr = fmt.Errorf("extra data after JSON value")
			}
		}
		if derr != nil {
			return auditInvalid(0, nil, AuditGenesisHash, nil,
				fmt.Sprintf("malformed JSON on line %d: %v", lineNo, derr), 0)
		}
		e := entry{line: lineNo}
		if obj, ok := raw.(map[string]any); ok {
			e.val = obj
		}
		entries = append(entries, e)
		if rerr == io.EOF {
			break
		}
	}
	if len(entries) == 0 {
		return auditInvalid(0, nil, AuditGenesisHash, nil,
			"empty audit ledger — fail closed (no BOOT entry)", 0)
	}

	counts := map[string]int{}
	manifests := []string{}
	prevHash := AuditGenesisHash
	expectedSeq := 1
	tip := AuditGenesisHash
	total := 0

	for _, e := range entries {
		if e.val == nil {
			return auditInvalid(total, counts, tip, manifests,
				fmt.Sprintf("line %d: entry is not a JSON object", e.line), e.line)
		}
		v := e.val
		plane := auditPlaneString(v["plane"])
		if !auditPlaneKnown(plane) {
			return auditInvalid(total, counts, tip, manifests,
				fmt.Sprintf("line %d: unknown plane %s (expected one of ('http', 'dns', 'l4'))",
					e.line, pyRepr(v["plane"])), e.line)
		}
		if seq, ok := v["seq"]; !ok || !auditSeqEquals(seq, expectedSeq) {
			got := "None"
			if ok {
				got = pyRepr(seq)
			}
			return auditInvalid(total, counts, tip, manifests,
				fmt.Sprintf("line %d: seq %s != expected %d", e.line, got, expectedSeq), e.line)
		}
		if got := auditHashString(v["prev_hash"]); got != prevHash {
			want := prevHash
			if len(want) > 16 {
				want = want[:16]
			}
			gotShort := got
			if len(gotShort) > 16 {
				gotShort = gotShort[:16]
			}
			return auditInvalid(total, counts, tip, manifests,
				fmt.Sprintf("line %d: prev_hash does not chain (expected %s…, got %s…)",
					e.line, want, gotShort), e.line)
		}
		stored := auditHashString(v["curr_hash"])
		recomputed := computeAuditEntryHash(v)
		if stored != recomputed {
			return auditInvalid(total, counts, tip, manifests,
				fmt.Sprintf("line %d: curr_hash mismatch — entry was modified after being written", e.line), e.line)
		}
		counts[auditDecisionString(v["decision"])]++
		if m := auditManifestString(v["manifest_sha256"]); m != "" && !manifestSeen(manifests, m) {
			manifests = append(manifests, m)
		}
		prevHash = stored
		tip = stored
		expectedSeq++
		total++
	}
	return auditValid(total, counts, tip, manifests)
}

// computeAuditEntryHash mirrors audit.py compute_entry_hash: sha256 over
// pyCanonicalJSON(entry minus curr_hash).
func computeAuditEntryHash(entry map[string]any) string {
	payload := make(map[string]any, len(entry))
	for k, v := range entry {
		if k == "curr_hash" {
			continue
		}
		payload[k] = v
	}
	sum := sha256.Sum256(pyCanonicalJSON(payload))
	return hex.EncodeToString(sum[:])
}

// auditPlaneString mirrors str(entry.get("plane") or "http"): missing, null
// or empty falls back to "http"; other values render like Python str().
func auditPlaneString(v any) string {
	if v == nil {
		return "http"
	}
	if s, ok := v.(string); ok {
		if s == "" {
			return "http"
		}
		return s
	}
	if n, ok := v.(json.Number); ok {
		return n.String()
	}
	if b, ok := v.(bool); ok {
		if b {
			return "True"
		}
		return "False"
	}
	return "http"
}

func auditPlaneKnown(p string) bool {
	for _, want := range auditPlanes {
		if p == want {
			return true
		}
	}
	return false
}

// auditSeqEquals mirrors `seq != expected_seq`: Python compares the parsed
// JSON value to the int, so json.Number("2") == 2 is true while "2" (a
// string) or 2.5 is not.
func auditSeqEquals(seq any, expected int) bool {
	n, ok := seq.(json.Number)
	if !ok {
		return false
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	return err == nil && int(i) == expected
}

// auditHashString renders a hash field the way Python's str() would before
// slicing: strings verbatim, null as "None", numbers as their literal.
func auditHashString(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "True"
		}
		return "False"
	default:
		return fmt.Sprintf("%v", t)
	}
}

// auditDecisionString mirrors str(entry.get("decision") or "?").
func auditDecisionString(v any) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return "?"
}

// auditManifestString accepts only non-empty string manifests (Python
// appends any truthy value, but the writer only ever writes hex strings).
func auditManifestString(v any) string {
	s, _ := v.(string)
	return s
}

func manifestSeen(list []string, m string) bool {
	for _, have := range list {
		if have == m {
			return true
		}
	}
	return false
}

// pyRepr renders a parsed JSON value like Python's repr() for the error
// strings (repr is only ever needed for seq/plane values here).
func pyRepr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(t) + "'"
	case json.Number:
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

// pyCanonicalJSON renders v exactly like Python's
// json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False):
// compact separators, keys sorted at every level, strings escaped with
// Python's rules (" and \, short forms for \b \f \n \r \t, \u00xx lowercase
// for the other C0 controls, raw UTF-8 otherwise), numbers verbatim
// (json.Number), null/true/false lowercase. Unlike encoding/json this never
// escapes U+2028/U+2029 and matches Python for \b and \f.
func pyCanonicalJSON(v any) []byte {
	var b strings.Builder
	pyWriteValue(&b, v)
	return []byte(b.String())
}

// pyCanonicalNumber renders a JSON number literal the way Python's json
// round-trip would: an integer literal (no '.', 'e' or 'E') re-renders as
// exact decimal digits at arbitrary precision (a 2^53+ literal never loses
// a digit, and "-0" normalizes to "0"), while any other literal parses as a
// float64 and re-renders in Python's repr form — the shortest round-tripping
// digits, fixed notation for 1e-4 <= |v| < 1e16 and exponent form otherwise
// (pyFloat's contract, golden-tested against Python in pep_manifest.go).
// Python's verifier parses every number before re-dumping, so ts values
// written as repr floats round-trip to the same bytes this way, while a
// verbatim literal would drift on "1E2"-style spellings Python never writes.
func pyCanonicalNumber(lit string) string {
	if !strings.ContainsAny(lit, ".eE") {
		if bi, ok := new(big.Int).SetString(lit, 10); ok {
			return bi.String()
		}
		return lit
	}
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		return lit
	}
	raw, merr := pyFloat(f).MarshalJSON()
	if merr != nil {
		return lit
	}
	return string(raw)
}

func pyWriteValue(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		pyWriteString(b, t)
	case json.Number:
		b.WriteString(pyCanonicalNumber(t.String()))
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			pyWriteValue(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pyWriteString(b, k)
			b.WriteByte(':')
			pyWriteValue(b, t[k])
		}
		b.WriteByte('}')
	default:
		// The verifier only feeds pyCanonicalJSON values produced by
		// json.Decoder with UseNumber — the cases above cover all of them.
		// Anything else marshals through encoding/json as a last resort.
		raw, err := json.Marshal(t)
		if err != nil {
			b.WriteString("null")
			return
		}
		b.Write(raw)
	}
}

// pyWriteString escapes s exactly like Python's json.dumps C encoder with
// ensure_ascii=False: the two mandatory characters, short escapes for the
// five C0 controls Python shortens, \u00xx (lowercase 4-hex) for the rest,
// and raw UTF-8 for everything above 0x1F.
func pyWriteString(b *strings.Builder, s string) {
	b.WriteByte('"')
	const hexDigits = "0123456789abcdef"
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[r>>4])
				b.WriteByte(hexDigits[r&0xF])
			} else if r > utf8.MaxRune {
				// Invalid rune (decoded replacement already applied upstream);
				// write the replacement character the way Python would emit
				// a U+FFFD it read back.
				b.WriteRune(utf8.RuneError)
			} else if utf16.IsSurrogate(r) {
				// json.Decode never produces lone surrogates (they arrive as
				// U+FFFD), so this branch is unreachable from the verifier;
				// kept as a Python-shaped safety net.
				b.WriteString(`\u`)
				for shift := 12; shift >= 0; shift -= 4 {
					b.WriteByte(hexDigits[(r>>uint(shift))&0xF])
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}
