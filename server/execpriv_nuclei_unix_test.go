//go:build unix

package server

import (
	"slices"
	"strings"
	"testing"
)

func TestNucleiShimArgsInjectsFlagsAndOutput(t *testing.T) {
	cfg := nucleiShimConfig{Real: "/usr/bin/nuclei", RateLimit: 5, Concurrency: 10}
	args, outPath := nucleiShimArgs([]string{"-u", "https://target.example"}, cfg, ".artex-nuclei-abc.jsonl")
	if outPath != ".artex-nuclei-abc.jsonl" {
		t.Fatalf("outPath = %q, want generated name", outPath)
	}
	for _, want := range []string{"-jsonl", "-o", ".artex-nuclei-abc.jsonl", "-duc", "-no-interactsh", "-rate-limit", "5", "-c", "10"} {
		if !slices.Contains(args, want) {
			t.Fatalf("args %v missing injected %q", args, want)
		}
	}
	if args[0] != "-u" || args[1] != "https://target.example" {
		t.Fatalf("original args not preserved first: %v", args)
	}
}

func TestNucleiShimArgsRespectsCallerFlagsAndStripsUpdates(t *testing.T) {
	cfg := nucleiShimConfig{Real: "/usr/bin/nuclei", RateLimit: 5, Concurrency: 10}
	args, outPath := nucleiShimArgs(
		[]string{"-u", "https://t.example", "-o", "mine.jsonl", "-rate-limit", "99", "-ut", "--update-templates", "-duc=false", "-no-interactsh=false", "-ut=true"},
		cfg, "generated.jsonl")
	if outPath != "" {
		t.Fatalf("outPath = %q, want empty (caller -o respected)", outPath)
	}
	if slices.Contains(args, "generated.jsonl") || slices.Contains(args, "-ut") || slices.Contains(args, "--update-templates") {
		t.Fatalf("args %v retain stripped/generated output flags", args)
	}
	for _, bad := range []string{"-duc=false", "-no-interactsh=false", "-ut=true"} {
		if slices.Contains(args, bad) {
			t.Fatalf("args %v retain caller override %q (shim policy must win)", args, bad)
		}
	}
	if !slices.Contains(args, "-duc") || !slices.Contains(args, "-no-interactsh") {
		t.Fatalf("args %v missing shim-owned -duc/-no-interactsh", args)
	}
	// Caller rate-limit wins: exactly one -rate-limit pair, value 99.
	n := 0
	for i, a := range args {
		if a == "-rate-limit" {
			n++
			if args[i+1] != "99" {
				t.Fatalf("rate-limit value = %q, want caller's 99: %v", args[i+1], args)
			}
		}
	}
	if n != 1 {
		t.Fatalf("-rate-limit occurrences = %d, want 1: %v", n, args)
	}
	if !slices.Contains(args, "-jsonl") {
		t.Fatalf("args %v missing -jsonl for caller's -o", args)
	}
}

func TestNucleiShimArgsProfileOffInjectsOnlySafetyFlags(t *testing.T) {
	args, _ := nucleiShimArgs([]string{"-u", "https://t.example"}, nucleiShimConfig{Real: "/usr/bin/nuclei"}, "out.jsonl")
	if slices.Contains(args, "-rate-limit") || slices.Contains(args, "-c") {
		t.Fatalf("profile-off args carry rate flags: %v", args)
	}
	if !slices.Contains(args, "-duc") || !slices.Contains(args, "-no-interactsh") {
		t.Fatalf("args %v missing safety flags", args)
	}
	if joined := strings.Join(args, " "); strings.Contains(joined, "-ut") {
		t.Fatalf("args carry an update flag: %v", args)
	}
}
