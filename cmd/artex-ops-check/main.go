// artex-ops-check prints the worker filesystem policy (landlock.WorkerPolicy)
// and checks the invariants an operator relies on for containment. It reads
// the compiled policy only: it does not apply Landlock, start containers or
// touch the database, so it runs anywhere the repository builds.
//
// Usage:
//
//	go run ./cmd/artex-ops-check            # human-readable dump
//	go run ./cmd/artex-ops-check --json     # machine-readable dump
//
// Exit: 0 every invariant holds, 1 an invariant failed, 2 usage error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/landlock"
)

// mustNotWrite are paths the worker policy must never make writable: panel
// code and keys, other data, kernel trees and the operator's extra bind
// prefix. They mirror landlock's grantRefusedRoots plus /mnt/extra.
var mustNotWrite = []string{"/app", "/data", "/keys", "/root", "/proc", "/sys", "/mnt/extra"}

// mustNotRead are paths the worker policy must not expose for reading.
var mustNotRead = []string{"/keys", "/root", "/data"}

type manifestRow struct {
	Path      string `json:"path"`
	Explicit  string `json:"explicit"`
	Effective string `json:"effective"`
}

type report struct {
	Kernel        string        `json:"kernel_os"`
	Arch          string        `json:"arch"`
	LandlockABI   int           `json:"landlock_abi"`
	RuleCount     int           `json:"rule_count"`
	ManifestCount int           `json:"manifest_count"`
	WritableDirs  []string      `json:"writable_dirs"`
	Manifest      []manifestRow `json:"manifest"`
	Failures      []string      `json:"failures"`
}

func build() report {
	p := landlock.WorkerPolicy()
	rep := report{
		Kernel:       runtime.GOOS,
		Arch:         runtime.GOARCH,
		LandlockABI:  landlock.ABI(),
		RuleCount:    len(p.Rules),
		WritableDirs: landlock.WorkerWritableDirs(),
		Failures:     []string{},
	}
	if err := p.Validate(); err != nil {
		rep.Failures = append(rep.Failures, "policy invalid: "+err.Error())
	}
	for _, m := range p.Manifest() {
		rep.Manifest = append(rep.Manifest, manifestRow{m.Path, m.Explicit.String(), m.Effective.String()})
	}
	rep.ManifestCount = len(rep.Manifest)
	for _, path := range mustNotWrite {
		if p.Effective(path)&landlock.Write != 0 {
			rep.Failures = append(rep.Failures, path+" is writable by worker commands")
		}
	}
	for _, path := range mustNotRead {
		if p.Effective(path)&landlock.Read != 0 {
			rep.Failures = append(rep.Failures, path+" is readable by worker commands")
		}
	}
	// The advertised working directories must actually be writable.
	for _, d := range rep.WritableDirs {
		if p.Effective(d)&landlock.Write == 0 {
			rep.Failures = append(rep.Failures, "advertised writable dir "+d+" is not writable in the policy")
		}
	}
	sort.Strings(rep.Failures)
	return rep
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artex-ops-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "artex-ops-check: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	rep := build()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "worker filesystem policy (landlock.WorkerPolicy)\n")
		fmt.Fprintf(stdout, "  host: %s/%s, Landlock ABI reported by this kernel: %d\n", rep.Kernel, rep.Arch, rep.LandlockABI)
		fmt.Fprintf(stdout, "  rules: %d (%d distinct paths)\n", rep.RuleCount, rep.ManifestCount)
		fmt.Fprintf(stdout, "  writable working dirs: %s\n", strings.Join(rep.WritableDirs, ", "))
		for _, m := range rep.Manifest {
			fmt.Fprintf(stdout, "    %-32s explicit=%-20s effective=%s\n", m.Path, m.Explicit, m.Effective)
		}
		fmt.Fprintf(stdout, "  note: this prints the policy only; it does not prove a worker kernel enforced it.\n")
		for _, f := range rep.Failures {
			fmt.Fprintf(stdout, "  FAIL: %s\n", f)
		}
	}
	if len(rep.Failures) > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
