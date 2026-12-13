package enrich

import (
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// pentestInsecureTLSEnv mirrors traffic.ARTEX_PENTEST_INSECURE_TLS: the
// explicit opt-in that disables TLS verification for enrichment probes
// (self-signed pentest targets). Off by default; probes routed through
// the recording proxy instead trust the proxy's MITM CA (see
// SetProxyCA), and direct probes verify against system roots.
const pentestInsecureTLSEnv = "ARTEX_PENTEST_INSECURE_TLS"

var insecureTLSWarnOnce sync.Once

func parsePentestInsecureTLS(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func pentestInsecureTLS() bool {
	return parsePentestInsecureTLS(os.Getenv(pentestInsecureTLSEnv))
}

// probeTLSConfig returns the TLS config for enrichment probes. With the
// insecure opt-in it skips verification (and warns once). Otherwise it
// verifies against system roots plus, when caPath is the recording
// proxy's MITM CA cert, that CA — the same trust shape as traffic replay.
func probeTLSConfig(caPath string) *tls.Config {
	if pentestInsecureTLS() {
		insecureTLSWarnOnce.Do(func() {
			slog.Warn("enrich: ARTEX_PENTEST_INSECURE_TLS is set — probe TLS certificates will NOT be verified (self-signed pentest targets only)")
		})
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // explicit operator opt-in above
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			slog.Warn("enrich: cannot read recording-proxy CA for probe verification", "path", caPath, "err", err)
		} else if !roots.AppendCertsFromPEM(pem) {
			slog.Warn("enrich: no certificate in recording-proxy CA file", "path", caPath)
		}
	}
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}
