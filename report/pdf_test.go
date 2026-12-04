package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func renderPDF(t *testing.T, fs []*db.DBFinding) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := FindingsPDF(&b, fs, exportNow); err != nil {
		t.Fatalf("FindingsPDF: %v", err)
	}
	return b.Bytes()
}

func TestFindingsPDF(t *testing.T) {
	out := renderPDF(t, exportFixtures())
	if len(out) < 8 || !bytes.HasPrefix(out, []byte("%PDF-")) {
		t.Fatalf("head = %q", out[:min(8, len(out))])
	}
	if i := bytes.LastIndex(out, []byte("%%EOF")); i < 0 || i < len(out)-16 {
		t.Fatalf("tail = %q", out[len(out)-min(16, len(out)):])
	}
	s1 := sha256.Sum256(out)

	// byte-stable across calls (fixed generatedAt + fixed fixtures)
	s2 := sha256.Sum256(renderPDF(t, exportFixtures()))
	if hex.EncodeToString(s1[:]) != hex.EncodeToString(s2[:]) {
		t.Fatal("two calls must produce identical bytes")
	}

	// size grows with +1 finding
	fs := append(append([]*db.DBFinding{}, exportFixtures()...), &db.DBFinding{ID: 99, Severity: "low", VulnClass: "wibble", Name: "extra", CreatedAt: exportNow})
	if got := renderPDF(t, fs); len(got) <= len(out) {
		t.Fatalf("size did not grow with an extra finding: %d vs %d", len(got), len(out))
	}

	// 300-char name: no error, no panic, >= 1 page
	long := append([]*db.DBFinding{}, exportFixtures()...)
	long[0] = &db.DBFinding{ID: 21, Severity: "critical", VulnClass: "xss", Name: strings.Repeat("x", 300), CreatedAt: exportNow}
	big := renderPDF(t, long)
	pages := strings.Count(string(big), "/Type /Page") + strings.Count(string(big), "/Type/Page")
	if pages < 1 {
		t.Fatalf("expected >=1 page object, got %d", pages)
	}
}
