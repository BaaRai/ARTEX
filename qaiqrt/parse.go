package qaiqrt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ParsedCert holds structured metadata extracted from an X.509 certificate.
type ParsedCert struct {
	ChainIndex         int    `json:"chain_index"`
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	Serial             string `json:"serial"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
	IsCA               bool   `json:"is_ca"`
	Expired            bool   `json:"expired"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	KeyBits            int    `json:"key_bits"`
	Curve              string `json:"curve,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
}

// ParsedJWT holds structured header fields decoded from a compact JWT token.
type ParsedJWT struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ,omitempty"`
	KeyID     string `json:"kid,omitempty"`
	Curve     string `json:"crv,omitempty"`
}

// ParsedTLSDirective holds enabled and explicitly excluded tokens from a TLS config line.
type ParsedTLSDirective struct {
	Directive string   `json:"directive"`
	Enabled   []string `json:"enabled,omitempty"`
	Excluded  []string `json:"excluded,omitempty"`
}

type structuredEvidence struct {
	Certs []ParsedCert         `json:"certs,omitempty"`
	JWTs  []ParsedJWT          `json:"jwts,omitempty"`
	TLS   []ParsedTLSDirective `json:"tls,omitempty"`
}

var (
	compactJWTRE       = regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{2,})\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	pemCertBlockRE     = regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----`)
	negatedOpenSSLRE   = regexp.MustCompile(`(?:^|[\s:])![A-Za-z0-9_+-]+`)
	negatedApacheProto = regexp.MustCompile(`(?:^|\s)-(?:SSL|TLS)[A-Za-z0-9._-]+`)
	haproxyNoProtoRE   = regexp.MustCompile(`(?i)\bno-(?:ssl|tls)v?[0-9.]+\b`)
)

// ParseX509Certificates parses all PEM CERTIFICATE blocks in text (preserving
// chain order). When allowRawDER is true and no PEM blocks exist, it also tries
// decoding text as base64-encoded DER.
func ParseX509Certificates(text string, allowRawDER bool) []ParsedCert {
	var out []ParsedCert
	rest := []byte(text)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		out = append(out, certToParsed(cert, len(out)))
	}
	if len(out) == 0 && allowRawDER {
		compact := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, strings.TrimSpace(text))
		if len(compact) >= 64 {
			if der, err := base64.StdEncoding.DecodeString(compact); err == nil {
				if cert, err := x509.ParseCertificate(der); err == nil {
					out = append(out, certToParsed(cert, 0))
				}
			}
		}
	}
	return out
}

func certToParsed(cert *x509.Certificate, idx int) ParsedCert {
	alg, bits, curve := certPublicKeyInfo(cert)
	return ParsedCert{
		ChainIndex:         idx,
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		Serial:             cert.SerialNumber.Text(16),
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
		IsCA:               cert.IsCA,
		Expired:            time.Now().UTC().After(cert.NotAfter),
		PublicKeyAlgorithm: alg,
		KeyBits:            bits,
		Curve:              curve,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
	}
}

func certPublicKeyInfo(cert *x509.Certificate) (alg string, bits int, curve string) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), ""
	case *ecdsa.PublicKey:
		cName := ""
		if pub.Curve != nil && pub.Curve.Params() != nil {
			cName = pub.Curve.Params().Name
			bits = pub.Curve.Params().BitSize
		}
		return "ECDSA", bits, cName
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519"
	default:
		return cert.PublicKeyAlgorithm.String(), 0, ""
	}
}

// ParseJWTHeaders finds compact JWT tokens in text and base64url-decodes their headers.
func ParseJWTHeaders(text string) []ParsedJWT {
	matches := compactJWTRE.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []ParsedJWT
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(m[1])
		if err != nil {
			continue
		}
		var hdr struct {
			Alg string `json:"alg"`
			Typ string `json:"typ"`
			Kid string `json:"kid"`
			Crv string `json:"crv"`
		}
		if err := json.Unmarshal(raw, &hdr); err != nil || strings.TrimSpace(hdr.Alg) == "" {
			continue
		}
		key := hdr.Alg + "|" + hdr.Typ + "|" + hdr.Kid + "|" + hdr.Crv
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ParsedJWT{
			Algorithm: strings.TrimSpace(hdr.Alg),
			Type:      strings.TrimSpace(hdr.Typ),
			KeyID:     strings.TrimSpace(hdr.Kid),
			Curve:     strings.TrimSpace(hdr.Crv),
		})
	}
	return out
}

// ParseTLSDirectives parses nginx, Apache, and HAProxy TLS directives while
// separating enabled values from negated/excluded values (!3DES, -TLSv1.0, no-sslv3).
func ParseTLSDirectives(text string) []ParsedTLSDirective {
	var out []ParsedTLSDirective
	for _, rawLine := range strings.Split(text, "\n") {
		line := stripConfigComment(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dir := strings.ToLower(strings.TrimSuffix(fields[0], ":"))
		if !isTLSDirectiveName(dir) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimSuffix(strings.Join(fields[1:], " "), ";"))
		rest = strings.Trim(rest, `"'`)
		if rest == "" {
			continue
		}
		var rawTokens []string
		for _, tok := range strings.Fields(rest) {
			tok = strings.TrimSuffix(tok, ";")
			tok = strings.Trim(tok, `"'`)
			if strings.Contains(tok, ":") {
				for _, sub := range strings.Split(tok, ":") {
					if sub != "" {
						rawTokens = append(rawTokens, sub)
					}
				}
			} else if tok != "" {
				rawTokens = append(rawTokens, tok)
			}
		}
		d := ParsedTLSDirective{Directive: fields[0]}
		for _, tok := range rawTokens {
			low := strings.ToLower(tok)
			switch {
			case strings.HasPrefix(tok, "!"):
				d.Excluded = append(d.Excluded, strings.TrimPrefix(tok, "!"))
			case strings.HasPrefix(tok, "-") && (strings.Contains(low, "tls") || strings.Contains(low, "ssl") || strings.EqualFold(tok, "-all")):
				d.Excluded = append(d.Excluded, strings.TrimPrefix(tok, "-"))
			case strings.HasPrefix(low, "no-tls") || strings.HasPrefix(low, "no-ssl"):
				d.Excluded = append(d.Excluded, tok)
			default:
				d.Enabled = append(d.Enabled, strings.TrimPrefix(tok, "+"))
			}
		}
		if len(d.Enabled) > 0 || len(d.Excluded) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func isTLSDirectiveName(dir string) bool {
	switch dir {
	case "ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve",
		"sslprotocol", "sslciphersuite",
		"ssl-default-bind-ciphers", "ssl-default-bind-ciphersuites",
		"ssl-default-bind-options", "ssl-default-server-ciphers":
		return true
	}
	return false
}

func stripConfigComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func parseObservationStructured(o Observation) structuredEvidence {
	allowRawDER := o.Kind == ObservationCertificate
	return structuredEvidence{
		Certs: ParseX509Certificates(o.Text, allowRawDER),
		JWTs:  ParseJWTHeaders(o.Text),
		TLS:   ParseTLSDirectives(o.Text),
	}
}

// sanitizeForFallbackPQC removes PEM blocks (already parsed structurally),
// config comment lines, and negated OpenSSL/Apache/HAProxy exclusions so regex
// fallback checks do not emit false positives on commented or disabled ciphers.
func sanitizeForFallbackPQC(text string) string {
	cleaned := pemCertBlockRE.ReplaceAllString(text, " ")
	lines := strings.Split(cleaned, "\n")
	kept := make([]string, 0, len(lines))
	for _, raw := range lines {
		line := stripConfigComment(raw)
		if line == "" {
			continue
		}
		line = negatedOpenSSLRE.ReplaceAllString(line, " ")
		line = negatedApacheProto.ReplaceAllString(line, " ")
		line = haproxyNoProtoRE.ReplaceAllString(line, " ")
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func collectStructuredIssues(o Observation, se structuredEvidence, add func(PQCEntry)) {
	for _, cert := range se.Certs {
		ev := fmt.Sprintf("X.509[%d] subject=%q alg=%s bits=%d", cert.ChainIndex, cert.Subject, cert.PublicKeyAlgorithm, cert.KeyBits)
		if cert.Curve != "" {
			ev += " curve=" + cert.Curve
		}
		ev += " sig=" + cert.SignatureAlgorithm + " expires=" + cert.NotAfter
		if cert.Expired {
			ev += " (expired)"
		}
		switch strings.ToUpper(cert.PublicKeyAlgorithm) {
		case "RSA":
			issue := syntheticIssue("rsa", ev)
			if cert.KeyBits > 0 {
				issue.Algorithm = fmt.Sprintf("RSA-%d (X.509)", cert.KeyBits)
			}
			add(issue)
		case "ECDSA":
			issue := syntheticIssue("ecdsa", ev)
			if cert.Curve != "" {
				issue.Algorithm = fmt.Sprintf("ECDSA %s (X.509)", cert.Curve)
			}
			add(issue)
		case "ED25519":
			issue := syntheticIssue("ecdsa", ev)
			issue.Algorithm = "Ed25519 (X.509)"
			add(issue)
		}
		sigLow := strings.ToLower(cert.SignatureAlgorithm)
		if strings.Contains(sigLow, "sha1") {
			add(syntheticIssue("sha1", ev))
		}
		if strings.Contains(sigLow, "md5") {
			add(syntheticIssue("md5", ev))
		}
		add(syntheticIssue("x509", ev))
	}

	for _, jwt := range se.JWTs {
		upper := strings.ToUpper(jwt.Algorithm)
		ev := fmt.Sprintf("JWT header alg=%s", jwt.Algorithm)
		if jwt.KeyID != "" {
			ev += " kid=" + jwt.KeyID
		}
		switch {
		case strings.HasPrefix(upper, "RS"), strings.HasPrefix(upper, "PS"):
			issue := syntheticIssue("rs256", ev)
			issue.Algorithm = fmt.Sprintf("JWT %s", upper)
			add(issue)
		case strings.HasPrefix(upper, "ES"), upper == "EDDSA":
			issue := syntheticIssue("ecdsa", ev)
			issue.Algorithm = fmt.Sprintf("JWT %s", upper)
			add(issue)
		}
	}

	for _, dir := range se.TLS {
		if len(dir.Enabled) == 0 {
			continue
		}
		ev := fmt.Sprintf("%s %s", dir.Directive, strings.Join(dir.Enabled, " "))
		for _, tok := range dir.Enabled {
			low := strings.ToLower(tok)
			if low == "sslv2" || low == "sslv3" || low == "tlsv1" || low == "tlsv1.0" || low == "tlsv1.1" || low == "tlsv1.2" {
				add(syntheticIssue("tls12", ev))
			}
			if strings.Contains(low, "3des") || strings.Contains(low, "des-cbc3") || strings.Contains(low, "des_cbc3") {
				add(syntheticIssue("3des", ev))
			}
			if strings.Contains(low, "aes128") || strings.Contains(low, "aes_128") {
				add(syntheticIssue("aes128", ev))
			}
			if strings.Contains(low, "ecdhe") || strings.Contains(low, "ecdsa") {
				add(syntheticIssue("ecdsa", ev))
			} else if strings.Contains(low, "rsa") {
				add(syntheticIssue("rsa", ev))
			}
		}
	}
	_ = o
}
