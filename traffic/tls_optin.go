package traffic

import (
	"os"
	"strings"
)

// pentestInsecureTLSEnv is the explicit operator opt-in that disables
// upstream TLS certificate verification for the recording proxy and for
// panel-to-egress-proxy connections. It exists for pentest targets with
// self-signed certificates, where verification would make capture
// impossible; it is OFF by default so a network MITM between ARTEX and a
// target (or its egress proxy) cannot impersonate either.
const pentestInsecureTLSEnv = "ARTEX_PENTEST_INSECURE_TLS"

func pentestInsecureTLS() bool {
	return parsePentestInsecureTLS(os.Getenv(pentestInsecureTLSEnv))
}

func parsePentestInsecureTLS(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
