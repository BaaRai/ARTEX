// pep-audit-verify verifies a PEP hash-chained audit ledger
// (audit_chain.jsonl) with the same semantics as
// pep/rhodawk.proxy.audit's verify_audit_chain — see sandbox/pep_audit.go.
//
// Exit codes: 0 valid, 1 tampered/invalid ledger, 2 unusable input (missing
// or unreadable file — distinguishable via errors.Is(err, os.ErrNotExist)).
//
// Usage: pep-audit-verify <ledger.jsonl> [--json]   (--json is the default;
// the flag exists for scripts that want to be explicit).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Rhodawk-AI/platform/sandbox"
)

func main() {
	args := os.Args[1:]
	path := ""
	for _, a := range args {
		if a == "--json" {
			continue // JSON is the (only) output format; the flag is accepted for scripts
		}
		if a == "-h" || a == "--help" {
			fmt.Println("usage: pep-audit-verify <ledger.jsonl> [--json]")
			os.Exit(0)
		}
		if path == "" {
			path = a
		} else {
			fmt.Fprintln(os.Stderr, "pep-audit-verify: exactly one ledger path is expected")
			os.Exit(2)
		}
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "usage: pep-audit-verify <ledger.jsonl> [--json]")
		os.Exit(2)
	}

	res, err := sandbox.VerifyAuditChainFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "pep-audit-verify: no ledger at %s\n", path)
		} else {
			fmt.Fprintf(os.Stderr, "pep-audit-verify: %v\n", err)
		}
		os.Exit(2)
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "pep-audit-verify: %v\n", err)
		os.Exit(2)
	}
	fmt.Println(string(out))
	if res.Valid {
		os.Exit(0)
	}
	os.Exit(1)
}
