package intercept

import (
	"encoding/json"
	"testing"
)

// TestClassifyHTTPActionExecWrapperMutations pins the mutation lease for the two
// wrappers whose child command is a separate argv and therefore never reached
// the per-client method and body flags: find's -exec and GNU parallel's command
// list. A mutating child classified read-only could run beside another intent's
// mutation of the same stateful host.
func TestClassifyHTTPActionExecWrapperMutations(t *testing.T) {
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		{
			name:      "find_exec_post_body",
			command:   `find . -name '*.sh' -exec curl -d 'a=1' https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_execdir_put",
			command:   `find . -type f -execdir curl -X PUT --data-binary @payload https://target.lab.local/api +`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_ok_delete",
			command:   `find . -name x -ok curl --request DELETE https://target.lab.local/api \;`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "parallel_post",
			command:   `parallel -j2 curl -d 'a=1' https://target.lab.local/api ::: one two`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Read-only children stay reads: the lease must not be taken for
			// them, which is the false-positive class #1624 is about.
			name:      "find_exec_get",
			command:   `find . -name x -exec curl -s https://target.lab.local/ \;`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "find_exec_echo",
			command:   `find . -name x -exec echo {} \;`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "parallel_echo",
			command:   `parallel echo ::: a b c`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// A quoted pattern that merely contains the wrapper words is not a
			// wrapper: the segment's own program is grep.
			name:      "grep_pattern_mentioning_parallel",
			command:   `grep -r "parallel curl -d" docs/`,
			wantMut:   false,
			wantHosts: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mut := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command, mut, tc.wantMut, hosts)
			}
			if len(hosts) != len(tc.wantHosts) {
				t.Fatalf("ClassifyHTTPAction(%q): hosts = %v, want %v", tc.command, hosts, tc.wantHosts)
			}
			for i, want := range tc.wantHosts {
				if hosts[i] != want {
					t.Fatalf("ClassifyHTTPAction(%q): hosts[%d] = %q, want %q (all=%v)", tc.command, i, hosts[i], want, hosts)
				}
			}
		})
	}
}
