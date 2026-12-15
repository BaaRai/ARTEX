package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateSeedsAccepts(t *testing.T) {
	got, err := validateSeeds([]string{"Example.COM.", "sub.example.com", "198.51.100.7", "198.51.100.0/24", "2001:db8::1"})
	if err != nil {
		t.Fatalf("validateSeeds: %v", err)
	}
	want := []string{"example.com", "sub.example.com", "198.51.100.7", "198.51.100.0/24", "2001:db8::1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("seed %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestValidateSeedsDeduplicates(t *testing.T) {
	got, err := validateSeeds([]string{"example.com", "EXAMPLE.com", "example.com."})
	if err != nil {
		t.Fatalf("validateSeeds: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %v, want one seed", got)
	}
}

func TestValidateSeedsRejects(t *testing.T) {
	for _, seed := range []string{
		"https://example.com",
		"*.example.com",
		"exa mple.com",
		"../example.com",
		"-example.com",
		"example..com",
		"example.com/24",
		"user@example.com",
		"example.com?x=1",
	} {
		if _, err := validateSeeds([]string{seed}); err == nil {
			t.Errorf("seed %q accepted", seed)
		}
	}
	if _, err := validateSeeds(nil); err == nil {
		t.Error("empty seeds accepted")
	}
	many := make([]string, maxSeeds+1)
	for i := range many {
		many[i] = "host" + strings.Repeat("a", i%5) + ".example.com"
	}
	if _, err := validateSeeds(many); err == nil {
		t.Error("over-limit seeds accepted")
	}
}

func TestReadLogTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scan.log")
	big := strings.Repeat("x", maxLogTailBytes+100) + "TAIL"
	if err := os.WriteFile(p, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	tail := readLogTail(p)
	if len(tail) != maxLogTailBytes || !strings.HasSuffix(tail, "TAIL") {
		t.Fatalf("tail len=%d suffix=%q", len(tail), tail[len(tail)-8:])
	}
	if got := readLogTail(filepath.Join(dir, "missing.log")); got != "" {
		t.Fatalf("missing log tail = %q", got)
	}
}

func TestValidID(t *testing.T) {
	for _, id := range []string{"abc123", "A_b-9"} {
		if !validID(id) {
			t.Errorf("validID(%q) = false", id)
		}
	}
	for _, id := range []string{"", "../x", "a/b", "a b", strings.Repeat("a", 65)} {
		if validID(id) {
			t.Errorf("validID(%q) = true", id)
		}
	}
}
