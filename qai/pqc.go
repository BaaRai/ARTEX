package qai

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// CryptoIssue is one quantum-relevant cryptographic weakness found in text
// (a finding, a captured header, a cipher suite list, a config file, ...).
type CryptoIssue struct {
	ID            string `json:"id"`
	Algorithm     string `json:"algorithm"`
	Evidence      string `json:"evidence"`
	Severity      string `json:"severity"`       // critical | high | medium | low
	QuantumImpact string `json:"quantum_impact"` // shor | grover | none-hash | protocol
	Replacement   string `json:"replacement"`
	Note          string `json:"note"`
}

// pqcRule is a single detector. Patterns are deliberately conservative: this
// is an analyst aid, not a certificate parser.
type pqcRule struct {
	id, algorithm, severity, impact, replacement, note string
	re                                                 *regexp.Regexp
}

var pqcRules = []pqcRule{
	{id: "rsa", algorithm: "RSA (any key size)", severity: "critical", impact: "shor", replacement: "ML-KEM-768 (Kyber) + ML-DSA-65 (Dilithium)", note: "Shor's algorithm breaks RSA on a sufficiently large fault-tolerant quantum computer."},
	{id: "ecdsa", algorithm: "ECDSA / ECDH", severity: "critical", impact: "shor", replacement: "ML-DSA-65 / ML-KEM-768", note: "Elliptic-curve discrete log is broken by Shor's algorithm."},
	{id: "dh", algorithm: "Finite-field Diffie-Hellman", severity: "critical", impact: "shor", replacement: "ML-KEM-768 (Kyber)", note: "Discrete log in finite fields is broken by Shor's algorithm."},
	{id: "dsa", algorithm: "DSA", severity: "critical", impact: "shor", replacement: "ML-DSA-65 (Dilithium)", note: "DSA signatures rely on discrete log."},
	{id: "sha1", algorithm: "SHA-1", severity: "high", impact: "none-hash", replacement: "SHA-256 / SHA-512", note: "Grover only gives a quadratic speedup for hashes, but SHA-1 is already classically broken."},
	{id: "md5", algorithm: "MD5", severity: "high", impact: "none-hash", replacement: "SHA-256 / SHA-512", note: "Collision resistance is broken classically; hash-length doubling does not fix it."},
	{id: "aes128", algorithm: "AES-128", severity: "medium", impact: "grover", replacement: "AES-256", note: "Grover's algorithm halves the effective symmetric key strength."},
	{id: "3des", algorithm: "3DES / DES", severity: "high", impact: "grover", replacement: "AES-256-GCM", note: "Small effective key size; Grover lowers it further."},
	{id: "blowfish", algorithm: "Blowfish / RC4", severity: "high", impact: "grover", replacement: "AES-256-GCM", note: "Legacy stream/ block ciphers with known weaknesses."},
	{id: "rs256", algorithm: "JWT RS256 / ES256", severity: "high", impact: "shor", replacement: "ML-DSA-65 or PS256 with 4096-bit RSA (transitional)", note: "Token signatures based on RSA/ECC become forgeable with a CRQC."},
	{id: "tls12", algorithm: "TLS 1.0 / 1.1 / 1.2 (non-hybrid)", severity: "medium", impact: "protocol", replacement: "TLS 1.3 with hybrid X25519+ML-KEM-768", note: "Classical key exchange in TLS has no post-quantum guarantee."},
	{id: "ssh", algorithm: "SSH host key (rsa/ecdsa/ecdsa-sha2)", severity: "high", impact: "shor", replacement: "sntrup761x25519-sha512@openssh.com + ssh-ed25519 or ML-DSA host keys", note: "SSH key exchange and host authentication need PQ/hybrid algorithms."},
	{id: "ike", algorithm: "IKEv2 with classical DH group", severity: "high", impact: "shor", replacement: "IKEv2 with ML-KEM (RFC 9370) or hybrid group", note: "VPN key establishment relies on discrete log."},
	{id: "x509", algorithm: "X.509 certificate chain without PQ signature", severity: "medium", impact: "shor", replacement: "Hybrid PQ certificates (ML-DSA + ECDSA)", note: "Long-lived certificates need quantum-resistant signatures."},
}

func init() {
	patterns := []string{
		`(?i)RSA(?:[_-]?(?:1024|2048|3072|4096))?`,
		`(?i)\bECDSA\b|\bECDH\b|\bEC[ -]?curve\b`,
		`(?i)\bDH(?:E)?[ -]?(?:group|modp)?\d*\b`,
		`(?i)\bDSA\b`,
		`(?i)\bSHA[ -]?1\b`,
		`(?i)\bMD5\b`,
		`(?i)\bAES[ -]?128\b`,
		`(?i)\b3DES\b|\bDES-EDE\b`,
		`(?i)\bBlowfish\b|\bRC4\b`,
		`(?i)\bRS256\b|\bES256\b|\bRS512\b|\bES512\b`,
		`(?i)\bTLSv?(?:1\.0|1\.1|1\.2)\b|\bTLS 1\.[012]\b`,
		`(?i)\bssh-(?:rsa|ecdsa)[^\s,]*`,
		`(?i)\b(?:modp|dh_group|group)\d+\b|\bikev2\b`,
		`(?i)\bX\.509\b|\bcertificate chain\b`,
	}
	for i := range pqcRules {
		pqcRules[i].re = regexp.MustCompile(patterns[i])
	}
}

// AssessPQC scans a blob of text and returns the distinct quantum-relevant
// issues found, with the strongest severity first.
func AssessPQC(text string) []CryptoIssue {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	var out []CryptoIssue
	seen := map[string]bool{}
	for _, rule := range pqcRules {
		var evidence []string
		for _, line := range lines {
			if rule.re.MatchString(line) {
				s := strings.TrimSpace(line)
				if len(s) > 220 {
					s = s[:220] + "…"
				}
				evidence = append(evidence, s)
				if len(evidence) >= 3 {
					break
				}
			}
		}
		if len(evidence) == 0 || seen[rule.id] {
			continue
		}
		seen[rule.id] = true
		out = append(out, CryptoIssue{
			ID: rule.id, Algorithm: rule.algorithm, Evidence: strings.Join(evidence, " | "),
			Severity: rule.severity, QuantumImpact: rule.impact,
			Replacement: rule.replacement, Note: rule.note,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return severityRank(out[i].Severity) > severityRank(out[j].Severity) })
	return out
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// PQCSummary is a compact roll-up for the API/tool result.
type PQCSummary struct {
	ScannedBytes int            `json:"scanned_bytes"`
	Issues       []CryptoIssue  `json:"issues"`
	Verdict      string         `json:"verdict"`
	Counts       map[string]int `json:"counts"`
}

// SummarizePQC builds the roll-up used by the agent tool and HTTP endpoint.
func SummarizePQC(text string) PQCSummary {
	issues := AssessPQC(text)
	counts := map[string]int{}
	for _, i := range issues {
		counts[i.Severity]++
	}
	verdict := "no quantum-relevant algorithms detected"
	if counts["critical"] > 0 {
		verdict = "critical: classical public-key crypto vulnerable to Shor's algorithm"
	} else if counts["high"] > 0 {
		verdict = "high: quantum-vulnerable or classically broken primitives detected"
	} else if counts["medium"] > 0 {
		verdict = "medium: migration to post-quantum/hybrid algorithms recommended"
	}
	return PQCSummary{ScannedBytes: len(text), Issues: issues, Verdict: verdict, Counts: counts}
}

// PQCChecklist returns the NIST-post-quantum migration checklist. It is used
// by the report generator and by the qai_pqc_assess tool when no target text
// is supplied.
func PQCChecklist() []string {
	return []string{
		"Inventory every RSA/ECDH/ECDSA/DH use (TLS, VPN, SSH, JWT, code signing, key wrapping).",
		"Adopt ML-KEM-768 (FIPS 203) for key establishment; prefer hybrid X25519+ML-KEM during transition.",
		"Adopt ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures; keep hybrid certificates where interoperability requires it.",
		"Raise symmetric keys to AES-256 and hashes to SHA-384/SHA-512 to counter Grover's quadratic speedup.",
		"Move to TLS 1.3 with hybrid groups and IKEv2 post-quantum key exchange (RFC 9370).",
		"Plan crypto-agility: algorithm identifiers, key rotation paths and inventory updates must be configurable.",
		fmt.Sprintf("%d detector rules available (see /api/qai/pqc/rules).", len(pqcRules)),
	}
}
