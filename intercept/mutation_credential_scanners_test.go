package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// Credential attacks and form submitting scanner modes send state changing
// requests, so they need the mutation lease for their target host. Plain
// GET crawling and read-only scans stay read-only.
func TestClassifyCredentialScanners(t *testing.T) {
	cases := []struct {
		command string
		host    string
		mut     bool
	}{
		{`hydra -l admin -P pass.txt example.com http-post-form "/login:user=^USER^&pass=^PASS^:F=invalid"`, "example.com", true},
		{`hydra -l admin -P pass.txt example.com https-post-form "/login:user=^USER^&pass=^PASS^:F=invalid"`, "example.com", true},
		{`hydra -l admin -P pass.txt -s 2222 example.com ssh`, "example.com", true},
		{`hydra -l admin -P pass.txt https://example.com/login http-post-form "/login:user=^USER^:F=no"`, "example.com", true},
		{`ncrack -U users.txt -P pass.txt example.com:80`, "example.com", true},
		{`ncrack -U users.txt -P pass.txt https://example.com`, "example.com", true},
		{`ncrack -p 443 example.com`, "example.com", true},
		{`dalfox url https://example.com/search --method POST --data "q=test"`, "example.com", true},
		{`dalfox url https://example.com/search --data "q=test"`, "example.com", true},
		{`dalfox url "https://example.com/search?q=test"`, "example.com", false},
		{`katana -u https://example.com -automatic-form-fill`, "example.com", true},
		{`katana -u https://example.com -aff`, "example.com", true},
		{`katana -u https://example.com -d 2`, "example.com", false},
		{`katana -u https://example.com --form-extraction`, "example.com", false},
		{`katana -u https://example.com -aff=false`, "example.com", false},
		{`dalfox url "https://example.com/search?q=test" --method GET`, "example.com", false},
		{`hydra -l admin -P pass.txt http-post-form://example.com/login:user=^USER^:F=no`, "example.com", true},
		{`timeout 60 hydra -l admin -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -h`, "", false},
		{`ncrack --help`, "", false},
		{`katana -h`, "", false},
		// CodeRabbit round on #2803: option values, bundles, brace
		// groups, per-target options, and launcher paths must not
		// lose or invent the target host.
		{`hydra -T 4 -l admin -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -c 1 -l admin -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -vL users.txt -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -V -l admin -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -l admin -P pass.txt {example.com,ssh}`, "example.com", true},
		{`ncrack -p 22 {example.com,other.example}`, "example.com", true},
		{`ncrack -oN results.txt -p 22 example.com`, "example.com", true},
		{`ncrack -p 22 ssh://example.com,cl=1`, "example.com", true},
		{`ncrack -p 22 example.com,cl=1`, "example.com", true},
		{`hydra -l admin -P pass.txt redis ssh`, "redis", true},
		{`ncrack -p 6379 redis`, "redis", true},
		{`dalfox url https://example.com/search -d q=test`, "example.com", true},
		{`dalfox url https://example.com/search -dq=test`, "example.com", true},
		{`dalfox url https://example.com {--method="$METHOD",--delay=0}`, "example.com", true},
		{`find . -maxdepth 0 -exec hydra -l admin -P pass.txt example.com ssh \;`, "example.com", true},
		{`find . -maxdepth 0 -exec ncrack -p 22 example.com \;`, "example.com", true},
		{`find . -maxdepth 0 -exec katana -u https://example.com --form-extraction \;`, "example.com", false},
		{`python3 -c 'import subprocess; subprocess.run(["hydra", "-l", "admin", "-P", "pass.txt", "example.com", "ssh"])'`, "", true},
		{`python3 -c 'import subprocess; subprocess.run(["ncrack", "-p", "22", "example.com"])'`, "", true},
		// An expansion attached to a value option is that option's
		// value, so the next word is still the target. The split
		// form keeps consuming its value word.
		{`hydra -l admin -p"$PASS" example.com ssh`, "example.com", true},
		{`hydra -vL"${USERS}.txt" -P pass.txt example.com ssh`, "example.com", true},
		{`hydra -l admin -p "$PASS" example.com ssh`, "example.com", true},
		{`ncrack -p"$PORT" example.com`, "example.com", true},
		{`ncrack -p "$PORT" example.com`, "example.com", true},
		{`ncrack -iL"$TARGETS" example.com`, "example.com", true},
		{`ncrack --user"$USERS" example.com`, "example.com", true},
		// A literal after the argv list closes is not part of the
		// scanner invocation, so a later --help on the same line
		// does not turn the attempt read-only. A concatenated list
		// still belongs to the same invocation.
		{`python3 -c 'import subprocess; subprocess.run(["hydra", "-l", "admin", "-P", "pass.txt", "example.com", "ssh"]), print("--help")'`, "", true},
		{`python3 -c 'import subprocess; subprocess.run(["hydra", "-l", "admin"] + ["-P", "pass.txt", "example.com", "ssh"]), print("--help")'`, "", true},
	}
	for _, tc := range cases {
		hosts, mut := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
		if mut != tc.mut {
			t.Errorf("%q: mutating = %v, want %v (hosts %v)", tc.command, mut, tc.mut, hosts)
		}
		if tc.host != "" && !slices.Contains(hosts, tc.host) {
			t.Errorf("%q: hosts = %v, want %q included", tc.command, hosts, tc.host)
		}
	}
	// A target only known at run time still mutates, with no host to
	// baseline, so callers fail closed instead of reading it as a read.
	if _, mut := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), `hydra -l admin -P pass.txt "$TARGET" http-post-form "/login:user=^USER^:F=no"`, ""); !mut {
		t.Error("hydra with variable target: mutating = false, want true")
	}
	// File based targets and per-target options name no extra host:
	// the file name, the service after -M, and the option suffix are
	// not destinations to baseline.
	noHost := []struct {
		command string
		bogus   string
	}{
		{`ncrack -iL targets.txt -p 22`, "targets.txt"},
		{`ncrack -oN results.txt -p 22 example.com`, "results.txt"},
		{`ncrack -p 22 ssh://example.com,cl=1`, "example.com,cl=1"},
		{`hydra -l admin -P pass.txt -M hosts.txt ftps`, "ftps"},
		{`hydra -l admin -P pass.txt -Mhosts.txt smb2`, "smb2"},
		{`hydra -l admin -P pass.txt -vM hosts.txt ftps`, "ftps"},
		{`hydra -l admin -P pass.txt -vM hosts.txt ftps`, "hosts.txt"},
		{`hydra ssh`, "ssh"},
		{`hydra -vL"${USERS}.txt" -P pass.txt example.com ssh`, "pass.txt"},
	}
	for _, tc := range noHost {
		hosts, mut := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
		if !mut {
			t.Errorf("%q: mutating = false, want true (hosts %v)", tc.command, hosts)
		}
		if slices.Contains(hosts, tc.bogus) {
			t.Errorf("%q: hosts = %v, want %q absent", tc.command, hosts, tc.bogus)
		}
	}
	// A brace expanded ncrack target list keeps every host.
	hosts, _ := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), `ncrack -p 22 {example.com,other.example}`, "")
	if !slices.Contains(hosts, "other.example") {
		t.Errorf("ncrack brace targets: hosts = %v, want other.example included", hosts)
	}
}
