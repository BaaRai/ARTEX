package db

import "testing"

// Row-bound AAD: a value sealed under the legacy table AAD opens only
// until InitSecrets completes backfill (rowBoundStrict); afterwards the
// fallback is refused, and ciphertext for one row never opens as another.
func TestRowBoundStrictRejectsLegacyAAD(t *testing.T) {
	b, err := newSecretBox(testSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	const pid, id = int64(7), int64(42)
	legacy, err := b.encrypt(colLLMProfileKey.aad(), "sk-rowbound-1")
	if err != nil {
		t.Fatal(err)
	}
	rowBound, err := b.encrypt(colLLMProfileKey.aadFor(pid, id), "sk-rowbound-1")
	if err != nil {
		t.Fatal(err)
	}

	prev := rowBoundStrict.Swap(false)
	t.Cleanup(func() { rowBoundStrict.Store(prev) })

	// Pre-strict: legacy fallback opens, row-bound opens, transplant fails.
	if p, err := b.decryptRowBound(colLLMProfileKey, pid, id, legacy); err != nil || p != "sk-rowbound-1" {
		t.Fatalf("legacy fallback pre-strict: %q %v", p, err)
	}
	if p, err := b.decryptRowBound(colLLMProfileKey, 99, id, rowBound); err == nil {
		t.Fatalf("transplanted row-bound ciphertext opened as another profile: %q", p)
	}

	rowBoundStrict.Store(true)
	if _, err := b.decryptRowBound(colLLMProfileKey, pid, id, legacy); err == nil {
		t.Fatal("legacy-AAD ciphertext opened after strict mode turned on")
	}
	if p, err := b.decryptRowBound(colLLMProfileKey, pid, id, rowBound); err != nil || p != "sk-rowbound-1" {
		t.Fatalf("row-bound open under strict: %q %v", p, err)
	}
}
