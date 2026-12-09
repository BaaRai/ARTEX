package qai

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// TLSProbeResult reports the negotiated TLS version, cipher suite, key
// exchange group, hybrid post-quantum status, and leaf certificate details.
type TLSProbeResult struct {
	Target           string `json:"target"`
	Reachable        bool   `json:"reachable"`
	TLSVersion       string `json:"tls_version,omitempty"`
	CipherSuite      string `json:"cipher_suite,omitempty"`
	KeyExchangeGroup string `json:"key_exchange_group,omitempty"`
	HybridPQC        bool   `json:"hybrid_pqc"`
	PostQuantumReady bool   `json:"post_quantum_ready"`
	CertAlgorithm    string `json:"cert_algorithm,omitempty"`
	CertKeyBits      int    `json:"cert_key_bits,omitempty"`
	CertNotAfter     string `json:"cert_not_after,omitempty"`
	Verdict          string `json:"verdict"`
	Error            string `json:"error,omitempty"`
}

// ProbeTLSPQC connects to target over TLS and checks whether the peer negotiates
// a post-quantum hybrid key exchange group such as X25519MLKEM768.
func ProbeTLSPQC(ctx context.Context, target string, insecureSkipVerify bool) TLSProbeResult {
	addr, serverName, err := normalizeTLSTarget(target)
	if err != nil {
		return TLSProbeResult{
			Target:  target,
			Verdict: "invalid target",
			Error:   err.Error(),
		}
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return TLSProbeResult{
			Target:  addr,
			Verdict: "connection failed",
			Error:   err.Error(),
		}
	}
	defer rawConn.Close()

	cfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify, // operator-explicit option for self-signed/internal targets
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
	tlsConn := tls.Client(rawConn, cfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return TLSProbeResult{
			Target:  addr,
			Verdict: "tls handshake failed",
			Error:   err.Error(),
		}
	}

	cs := tlsConn.ConnectionState()
	group, hybridPQ := describeCurveID(cs.CurveID)
	pqReady := cs.Version == tls.VersionTLS13 && hybridPQ

	certAlg, certBits, notAfter := inspectLeafCert(&cs)
	verdict := "classical key exchange only; enable TLS 1.3 X25519MLKEM768"
	if pqReady {
		verdict = fmt.Sprintf("post-quantum hybrid key exchange active (%s)", group)
	} else if cs.Version == tls.VersionTLS13 {
		verdict = fmt.Sprintf("TLS 1.3 active without hybrid PQC (%s)", group)
	} else {
		verdict = fmt.Sprintf("%s lacks post-quantum key exchange; upgrade to TLS 1.3 X25519MLKEM768", tlsVersionName(cs.Version))
	}

	return TLSProbeResult{
		Target:           addr,
		Reachable:        true,
		TLSVersion:       tlsVersionName(cs.Version),
		CipherSuite:      tls.CipherSuiteName(cs.CipherSuite),
		KeyExchangeGroup: group,
		HybridPQC:        hybridPQ,
		PostQuantumReady: pqReady,
		CertAlgorithm:    certAlg,
		CertKeyBits:      certBits,
		CertNotAfter:     notAfter,
		Verdict:          verdict,
	}
}

func normalizeTLSTarget(raw string) (addr, serverName string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("target host is required")
	}
	if strings.Contains(s, "://") {
		u, uerr := url.Parse(s)
		if uerr != nil || u.Host == "" {
			return "", "", fmt.Errorf("invalid target URL %q", raw)
		}
		s = u.Host
	} else {
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
	}
	host, port, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		host = strings.Trim(s, "[]")
		port = "443"
	}
	if host == "" {
		return "", "", fmt.Errorf("empty host in target %q", raw)
	}
	if port == "" {
		port = "443"
	}
	serverName = host
	if net.ParseIP(host) != nil {
		serverName = ""
	}
	return net.JoinHostPort(host, port), serverName, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func describeCurveID(id tls.CurveID) (name string, hybridPQ bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.CurveID(514): // MLKEM1024 (Go 1.27+ constant)
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	case 0:
		return "none (RSA key transport)", false
	default:
		return fmt.Sprintf("0x%04x", uint16(id)), false
	}
}

func inspectLeafCert(cs *tls.ConnectionState) (alg string, bits int, notAfter string) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return "", 0, ""
	}
	leaf := cs.PeerCertificates[0]
	notAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), notAfter
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, notAfter
	case ed25519.PublicKey:
		return "Ed25519", 256, notAfter
	default:
		return leaf.PublicKeyAlgorithm.String(), 0, notAfter
	}
}
