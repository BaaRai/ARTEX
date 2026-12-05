//go:build unix

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Onda 8 T3 — argv rewrite matrix. The wrap consumes the ARTEX_IDENTITY_* env
// contract (intercept.IdentityEnvFor) and gives known bins the engagement face
// when the argv's origins match the allowlist; everything else passes through
// byte-identical. Flag shapes come from docs/bin-identity-flags.md (real helps).

const (
	testUA      = "ARTEX-Assessment/1.0 (engagement=X9)"
	inOrigin    = "https://target.example:443"
	inOriginURL = "https://target.example/x?q=1" // paths/queries normalize to the same key
	outOrigin   = "https://other.test:443"
)

func testHeaders(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"X-Engagement-Ref": "x9", "Accept-Language": "pt-BR"})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func idEnv(t *testing.T, origins string) (string, string, string) {
	t.Helper()
	return testUA, testHeaders(t), origins
}

func TestWrapInjectsIdentityForKnownBinInScope(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	got := applyBinIdentity(ua, hdrs, origins, []string{"nuclei", "-u", inOriginURL, "-severity", "high"})
	wantPrefix := []string{"nuclei", "-u", inOriginURL, "-severity", "high"}
	if !reflect.DeepEqual(got[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("original argv mutated: %v", got)
	}
	injected := got[len(wantPrefix):]
	wantTail := []string{
		"-H", "User-Agent: " + testUA,
		"-H", "Accept-Language: pt-BR",
		"-H", "X-Engagement-Ref: x9", // sorted by canonical name: Accept < X
	}
	if !reflect.DeepEqual(injected, wantTail) {
		t.Fatalf("injected = %v\nwant     = %v", injected, wantTail)
	}
}

func TestWrapPassthroughMatrix(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	cases := []struct {
		name string
		argv []string
	}{
		{"out-of-scope url", []string{"nuclei", "-u", "https://other.test/p"}},
		{"mixed scopes are atomic", []string{"katana", "-u", inOriginURL, "-u", outOrigin}},
		{"no url at all", []string{"nuclei", "-tl", "-silent"}},
		{"unknown bin", []string{"curl", "-s", inOriginURL}},
		{"subfinder has no http flags", []string{"subfinder", "-d", "target.example"}},
		{"sqlmap passthrough", []string{"sqlmap", "-u", inOriginURL, "--batch"}},
		{"empty identity env", nil}, // replaced below
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv := tc.argv
			u, h, o := ua, hdrs, origins
			if tc.argv == nil {
				argv = []string{"ffuf", "-u", inOriginURL + "/FUZZ"}
				u, h, o = "", "", ""
			}
			if got := applyBinIdentity(u, h, o, argv); !reflect.DeepEqual(got, argv) {
				t.Fatalf("passthrough broke:\n got %v\nwant %v", got, argv)
			}
		})
	}
}

func TestWrapExplicitUAWinsHeadersStillInjected(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	argv := []string{"httpx", "-u", inOriginURL, "-H", "User-Agent: curl/8.5", "-H", "X-Own: v"}
	got := applyBinIdentity(ua, hdrs, origins, argv)
	if strings.Contains(strings.Join(got, "\x00"), "User-Agent: "+testUA) {
		t.Fatalf("identity UA injected over an explicit one: %v", got)
	}
	joined := strings.Join(got, "\x00")
	if !strings.Contains(joined, "X-Own\x00v") && !strings.Contains(joined, "X-Own: v") {
		t.Fatalf("caller header lost: %v", got)
	}
	// pinned headers absent from argv are appended, sorted, at the tail
	prefix := argv
	if !reflect.DeepEqual(got[:len(prefix)], prefix) {
		t.Fatalf("prefix mutated: %v", got)
	}
	wantTail := []string{"-H", "Accept-Language: pt-BR", "-H", "X-Engagement-Ref: x9"}
	if !reflect.DeepEqual(got[len(prefix):], wantTail) {
		t.Fatalf("tail = %v want %v", got[len(prefix):], wantTail)
	}
}

func TestWrapHeaderAlreadyPresentNotDuplicated(t *testing.T) {
	_, hdrs, origins := idEnv(t, inOrigin)
	argv := []string{"nuclei", "-u", inOriginURL, "-H", "x-engagement-ref: CUSTOM"}
	got := applyBinIdentity("", hdrs, origins, argv) // empty UA env → headers-only path
	if n := strings.Count(strings.Join(got, " "), "x-engagement-ref") + strings.Count(strings.Join(got, " "), "X-Engagement-Ref"); n != 1 {
		t.Fatalf("pinned header duplicated/case-mismatched past the existing one: %v", got)
	}
}

func TestWrapListFileGatesOnContents(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	dir := t.TempDir()

	inFile := filepath.Join(dir, "hosts.txt")
	os.WriteFile(inFile, []byte("# scan list\n"+inOriginURL+"\nhttps://target.example/other\n"), 0o600)
	got := applyBinIdentity(ua, hdrs, origins, []string{"nuclei", "-l", inFile, "-silent"})
	if !strings.Contains(strings.Join(got, "\x00"), "User-Agent: "+testUA) {
		t.Fatalf("all-in-scope list file did not engage identity: %v", got)
	}

	mixedFile := filepath.Join(dir, "mixed.txt")
	os.WriteFile(mixedFile, []byte(inOriginURL+"\n"+outOrigin+"\n"), 0o600)
	mixed := []string{"nuclei", "-l", mixedFile}
	if g := applyBinIdentity(ua, hdrs, origins, mixed); !reflect.DeepEqual(g, mixed) {
		t.Fatalf("mixed-scope list must pass through atomically: %v", g)
	}

	bigFile := filepath.Join(dir, "big.txt")
	os.WriteFile(bigFile, []byte(strings.Repeat(inOriginURL+"\n", 40000)), 0o600) // > cap → ignore file, no urls → passthrough
	big := []string{"nuclei", "-l", bigFile}
	if g := applyBinIdentity(ua, hdrs, origins, big); !reflect.DeepEqual(g, big) {
		t.Fatalf("oversized list must pass through: %v", g)
	}

	missing := []string{"nuclei", "-l", filepath.Join(dir, "ghost.txt")}
	if g := applyBinIdentity(ua, hdrs, origins, missing); !reflect.DeepEqual(g, missing) {
		t.Fatalf("missing list file must pass through: %v", g)
	}
}

func TestWrapDalfoxUsesDedicatedUAFlag(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	got := applyBinIdentity(ua, hdrs, origins, []string{"dalfox", "scan", inOriginURL})
	prefix := []string{"dalfox", "scan", inOriginURL}
	if !reflect.DeepEqual(got[:len(prefix)], prefix) {
		t.Fatalf("prefix mutated: %v", got)
	}
	wantTail := []string{"--user-agent", testUA, "-H", "Accept-Language: pt-BR", "-H", "X-Engagement-Ref: x9"}
	if !reflect.DeepEqual(got[len(prefix):], wantTail) {
		t.Fatalf("dalfox tail = %v want %v", got[len(prefix):], wantTail)
	}
}

func TestWrapDeterministicAndDefensive(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	argv := []string{"ffuf", "-u", inOriginURL + "/FUZZ", "-w", "words.txt"}
	a := applyBinIdentity(ua, hdrs, origins, argv)
	b := applyBinIdentity(ua, hdrs, origins, argv)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("non-deterministic injection: %v vs %v", a, b)
	}
	// malformed headers payload → degrade to UA-only injection, never panic.
	bad := applyBinIdentity(ua, "!!!not-b64!!!", origins, argv)
	joinedBad := strings.Join(bad, "\x00")
	if !strings.Contains(joinedBad, "User-Agent: "+testUA) {
		t.Fatalf("malformed headers must not kill the UA injection: %v", bad)
	}
	if strings.Contains(joinedBad, "Accept-Language") {
		t.Fatalf("malformed headers leaked a pinned value: %v", bad)
	}
}

// Reviewer onda 8 minor 7: the explicit-UA recognition FORMS themselves (-ua V,
// -ua=V, --user-agent V, --user-agent=V) suppress the identity UA injection —
// pinned headers absent from argv still get appended.
func TestWrapExplicitUAFlagForms(t *testing.T) {
	ua, hdrs, origins := idEnv(t, inOrigin)
	for _, form := range [][]string{
		{"-ua", "curl/8"},
		{"-ua=curl/8"},
		{"--user-agent", "curl/8"},
		{"--user-agent=curl/8"},
	} {
		argv := append([]string{"httpx", "-u", inOriginURL}, form...)
		got := applyBinIdentity(ua, hdrs, origins, argv)
		if strings.Contains(strings.Join(got, "\x00"), "User-Agent: "+testUA) {
			t.Errorf("form %v injected the identity UA anyway: %v", form, got)
		}
		if !strings.Contains(strings.Join(got, "\x00"), "X-Engagement-Ref: x9") {
			t.Errorf("form %v lost the pinned headers: %v", form, got)
		}
	}
}
