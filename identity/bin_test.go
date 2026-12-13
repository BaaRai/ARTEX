package identity

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	testUA      = "artex/1.0 (engagement=FS-17)"
	testOrigins = "https://a.com:443"
)

func TestApplyBinIdentityInjectsUAHeaderPair(t *testing.T) {
	out := ApplyBinIdentity(testUA, testOrigins, "nuclei", "-u", "https://a.com/x")
	want := []string{"nuclei", "-u", "https://a.com/x", "-H", "User-Agent: " + testUA}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("argv = %v, want %v", out, want)
	}
}

func TestApplyBinIdentityDalfoxUAFlag(t *testing.T) {
	out := ApplyBinIdentity(testUA, testOrigins, "dalfox", "url", "https://a.com")
	if len(out) < 2 || out[len(out)-2] != "--user-agent" || out[len(out)-1] != testUA {
		t.Fatalf("argv = %v, want trailing --user-agent %q", out, testUA)
	}
}

func TestApplyBinIdentityPassthroughs(t *testing.T) {
	cases := []struct {
		name        string
		ua, origins string
		argv        []string
	}{
		{"unknown bin", testUA, testOrigins, []string{"curl", "-u", "https://a.com"}},
		{"subfinder passthrough", testUA, testOrigins, []string{"subfinder", "-d", "a.com"}},
		{"empty env", "", "", []string{"nuclei", "-u", "https://a.com"}},
		{"no URL in argv", testUA, testOrigins, []string{"nuclei", "-tags", "cve"}},
		{"out-of-scope URL", testUA, testOrigins, []string{"nuclei", "-u", "https://b.com"}},
		{"UA without origins", testUA, "", []string{"nuclei", "-u", "https://a.com"}},
		{"explicit UA header wins", testUA, testOrigins, []string{"nuclei", "-H", "User-Agent: mine", "-u", "https://a.com"}},
		{"explicit --user-agent wins", testUA, testOrigins, []string{"nuclei", "--user-agent", "mine", "-u", "https://a.com"}},
		{"empty argv", testUA, testOrigins, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := ApplyBinIdentity(tc.ua, tc.origins, tc.argv...)
			if !reflect.DeepEqual(out, tc.argv) {
				t.Fatalf("argv = %v, want byte-identical %v", out, tc.argv)
			}
		})
	}
}

func TestApplyBinIdentityListFileGate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	inScope := write("in.txt", "# comment\n\nhttps://a.com/x\n")
	out := ApplyBinIdentity(testUA, testOrigins, "nuclei", "-l", inScope)
	if len(out) != len([]string{"nuclei", "-l", inScope})+2 {
		t.Fatalf("in-scope list did not inject: %v", out)
	}

	mixed := write("mixed.txt", "https://a.com/x\nhttps://b.com/y\n")
	out = ApplyBinIdentity(testUA, testOrigins, "nuclei", "-l", mixed)
	if len(out) != 3 {
		t.Fatalf("mixed-scope list should passthrough: %v", out)
	}

	big := write("big.txt", "https://a.com/x\n"+strings.Repeat("y\n", listFileCap))
	out = ApplyBinIdentity(testUA, testOrigins, "nuclei", "-l", big)
	if len(out) != 3 {
		t.Fatalf("oversized list should contribute nothing (passthrough): %v", out)
	}
}

func TestApplyBinIdentityOriginsMalformed(t *testing.T) {
	out := ApplyBinIdentity(testUA, " , "+testOrigins+" , ", "nuclei", "-u", "https://a.com/x")
	if len(out) != 5 {
		t.Fatalf("malformed origins env should still gate open: %v", out)
	}
}

func TestApplyBinIdentityDeterministic(t *testing.T) {
	argv := []string{"nuclei", "-u", "https://a.com/x"}
	first := ApplyBinIdentity(testUA, testOrigins, argv...)
	for i := 0; i < 8; i++ {
		if !reflect.DeepEqual(ApplyBinIdentity(testUA, testOrigins, argv...), first) {
			t.Fatal("non-deterministic argv")
		}
	}
}
