package enrich

import "testing"

func TestParsePentestInsecureTLS(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"1", true}, {"true", true}, {"TRUE", true}, {"yes", true}, {"on", true}, {" 1 ", true},
		{"", false}, {"0", false}, {"false", false}, {"no", false}, {"off", false}, {"2", false},
	} {
		if got := parsePentestInsecureTLS(tc.in); got != tc.want {
			t.Errorf("parsePentestInsecureTLS(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestProbeTLSConfigVerifiesByDefault(t *testing.T) {
	t.Setenv(pentestInsecureTLSEnv, "")
	cfg := probeTLSConfig("")
	if cfg.InsecureSkipVerify {
		t.Fatal("default probe TLS config must verify certificates")
	}
	if cfg.RootCAs == nil {
		t.Fatal("default probe TLS config must carry a root pool")
	}
}
