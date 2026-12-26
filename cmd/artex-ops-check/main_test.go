package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestBuildHoldsInvariants(t *testing.T) {
	rep := build()
	if len(rep.Failures) != 0 {
		t.Fatalf("failures = %v", rep.Failures)
	}
	if rep.RuleCount == 0 || rep.ManifestCount == 0 {
		t.Fatalf("empty policy: %+v", rep)
	}
	if len(rep.WritableDirs) == 0 {
		t.Fatal("no writable dirs reported")
	}
}

func TestRunJSON(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--json"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rep.Failures == nil {
		t.Fatal("failures must be an empty array, not null")
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--nope"}, &out, &errb); code != 2 {
		t.Fatalf("unknown flag exit = %d, want 2", code)
	}
	if code := run([]string{"extra"}, &out, &errb); code != 2 {
		t.Fatalf("extra arg exit = %d, want 2", code)
	}
	if code := run(nil, &out, &errb); code != 0 {
		t.Fatalf("default exit = %d, want 0: %s", code, out.String())
	}
}
