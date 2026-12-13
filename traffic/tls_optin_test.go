package traffic

import (
	"os"
	"testing"
)

// The traffic test harness uses self-signed upstream certificates
// (example.com) through the recording proxy, exactly like a pentest
// target — so the suite explicitly opts into insecure upstream TLS via
// ARTEX_PENTEST_INSECURE_TLS. Production defaults to verification.
func TestMain(m *testing.M) {
	os.Setenv(pentestInsecureTLSEnv, "1")
	os.Exit(m.Run())
}

func TestParsePentestInsecureTLS(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"1", true}, {"true", true}, {"yes", true}, {"on", true}, {" 1 ", true},
		{"", false}, {"0", false}, {"false", false}, {"off", false},
	} {
		if got := parsePentestInsecureTLS(tc.in); got != tc.want {
			t.Errorf("parsePentestInsecureTLS(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
