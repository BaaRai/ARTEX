package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// The outer shell expands a double-quoted sh -c payload before the nested
// shell runs it. The payload was dropped as soon as it held an expansion, so
// sh -c "curl -X DELETE https://host/$ID" was classified read-only: it needed
// no baseline, took no mutation lease and could be recorded as the baseline.
func TestClassifyHTTPActionShellPayloadWithExpansion(t *testing.T) {
	t.Parallel()
	const host = "api.example.test"
	cases := []struct {
		name    string
		command string
		want    bool
		host    string // "" when the destination is only known at run time
	}{
		{"parameter in the path", `sh -c "curl -X DELETE https://api.example.test/users/$ID"`, true, host},
		{"parameter as the URL", `sh -c "curl -X POST $U"`, true, ""},
		{"assigned parameter as the URL", `U=https://api.example.test/x; sh -c "curl -X POST $U"`, true, host},
		{"braced parameter", `bash -c "curl -X PUT ${BASE}/1"`, true, ""},
		{"parameter in a quoted header", `bash -c "curl -H 'Authorization: Bearer $T' -X DELETE https://api.example.test/1"`, true, host},
		{"substitution as the body", `sh -c "curl -d '$(cat body.json)' https://api.example.test/1"`, true, host},
		{"HTTPie body item", `sh -c "http https://api.example.test/1 name=$V"`, true, host},
		{"flag bundle", `bash -lc "curl -X POST https://api.example.test/$ID"`, true, host},
		{"behind a wrapper", `sudo bash -c "curl -X POST https://api.example.test/$ID"`, true, host},
		{"behind xargs", `xargs -I{} sh -c "curl -X POST https://api.example.test/$V/{}"`, true, host},
		{"loop with an escaped parameter", `bash -c "for i in 1 2; do curl -X POST https://api.example.test/$V/\$i; done"`, true, host},
		{"substitution as a loop condition", `sh -c "if $(ready); then curl -X POST https://api.example.test/1; fi"`, true, host},
		{"payload cut off by the expansion", `sh -c "curl '$U"`, true, ""},
		// The outer shell expands $U although the payload quotes it, so the
		// live request keeps its host next to the skipped preview.
		{"live request beside a preview", `U=https://api.example.test/x; sh -c "http --offline $U; http '$U' a=1"`, true, host},
		{"live request after an outer preview", `U=https://api.example.test/x; http --offline "$U"; sh -c "http '$U' a=1"`, true, host},
		{"ANSI-C newline before the request", `sh -c $'true\ncurl -X DELETE https://api.example.test/'"$ID"`, true, host},
		{"ANSI-C part cut at a NUL", `sh -c $'true\0 #'"; curl -X DELETE https://api.example.test/$ID"`, true, host},
		{"ANSI-C control-backslash before a zero", `sh -c $'echo hi\c\\0; curl -X POST https://api.example.test/'"$ID"`, true, host},
		// Bash 3.2 runs these two requests, Bash 5.2 does not.
		{"ANSI-C control-backslash before a newline", `sh -c $'true\c\\ncurl -X DELETE https://api.example.test/'"$ID"`, true, host},
		{"the same in a literal payload", `sh -c $'true\c\\ncurl -X DELETE https://api.example.test/'`, true, host},
		{"backslash-escaped spaces", `sh -c curl\ -X\ DELETE\ https://api.example.test/"$ID"`, true, host},
		{"ANSI-C space in the method flag", `sh -c $'curl -X\x20DELETE https://api.example.test/'"$ID"`, true, host},

		{"read-only request", `sh -c "curl https://api.example.test/$ID"`, false, host},
		{"read-only loop condition", `sh -c "if $(ready); then curl https://api.example.test/1; fi"`, false, host},
		{"printed request", `sh -c "echo curl -X POST $U"`, false, ""},
		{"printed quoted request", `sh -c "echo 'curl -X POST $U'"`, false, ""},
		{"ANSI-C request after a NUL", `sh -c $'echo hi\0; curl -X POST https://api.example.test/'"$ID"`, false, ""},
		{"printed backslash-escaped request", `sh -c echo\ curl\ --data=x\ https://api.example.test/"$ID"`, false, host},
		{"printed ANSI-C quotes", `sh -c $'echo \x27)\x27 https://api.example.test/'"$ID"`, false, ""},
		{"local command", `sh -c "cd $D && grep '$P' notes.txt"`, false, ""},
		{"whole payload is a parameter", `sh -c "$CMD"`, false, ""},
		{"whole payload is a substitution", `sh -c "$(cat run.sh)"`, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			input, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			hosts, mutating := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mutating != tc.want {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v", tc.command, mutating, tc.want)
			}
			if tc.host != "" && !slices.Contains(hosts, tc.host) {
				t.Errorf("ClassifyHTTPAction(%q) hosts = %v, want %s", tc.command, hosts, tc.host)
			}
		})
	}
}
