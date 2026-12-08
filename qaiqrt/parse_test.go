package qaiqrt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func makeTestRSA2048PEM(t *testing.T, cn string, expired bool) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(365 * 24 * time.Hour)
	if expired {
		notAfter = time.Now().Add(-24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func makeTestECDSAP256PEM(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(202),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func makeCompactJWT(headerJSON string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-1"}`))
	return hdr + "." + pay + ".c2ln"
}

func TestBuildGraphParsesRealX509Chain(t *testing.T) {
	leafPEM := makeTestRSA2048PEM(t, "leaf.example.test", true)
	caPEM := makeTestECDSAP256PEM(t, "ca.example.test")
	g := BuildGraph(9, []Observation{{
		Kind:   ObservationCertificate,
		Label:  "prod cert chain",
		Text:   leafPEM + "\n" + caPEM,
		Target: "leaf.example.test:443",
	}}, nil)

	var evNode *Node
	for _, n := range g.Nodes {
		if n.Kind == NodeEvidence {
			evNode = n
			break
		}
	}
	if evNode == nil {
		t.Fatal("expected evidence node")
	}
	certs, ok := evNode.Payload["parsed_certs"].([]ParsedCert)
	if !ok || len(certs) != 2 {
		t.Fatalf("parsed_certs = %#v", evNode.Payload["parsed_certs"])
	}
	if certs[0].PublicKeyAlgorithm != "RSA" || certs[0].KeyBits != 2048 || !certs[0].Expired {
		t.Fatalf("unexpected leaf cert metadata: %+v", certs[0])
	}
	if certs[1].PublicKeyAlgorithm != "ECDSA" || certs[1].Curve != "P-256" || !certs[1].IsCA {
		t.Fatalf("unexpected CA cert metadata: %+v", certs[1])
	}
	if g.Nodes[nodeKey(NodeAlgorithm, "rsa")] == nil || g.Nodes[nodeKey(NodeAlgorithm, "ecdsa")] == nil {
		t.Fatalf("expected rsa and ecdsa algorithm nodes in %+v", g.Nodes)
	}
}

func TestBuildGraphDecodesJWTHeadersAndIgnoresSymmetricHS256(t *testing.T) {
	rsJWT := makeCompactJWT(`{"alg":"RS256","typ":"JWT","kid":"k1"}`)
	hsJWT := makeCompactJWT(`{"alg":"HS256","typ":"JWT"}`)

	gRS := BuildGraph(10, []Observation{{
		Kind: ObservationJWT,
		Text: "Authorization: Bearer " + rsJWT,
	}}, nil)
	if gRS.Nodes[nodeKey(NodeAlgorithm, "rs256")] == nil {
		t.Fatalf("expected rs256 algorithm node for RS256 JWT")
	}

	gHS := BuildGraph(11, []Observation{{
		Kind: ObservationJWT,
		Text: "Authorization: Bearer " + hsJWT,
	}}, nil)
	if gHS.Summary.Algorithms != 0 {
		t.Fatalf("expected 0 Shor/asymmetric algorithm nodes for HS256 JWT, got %+v", gHS.Nodes)
	}
}

func TestBuildGraphTLSDirectivesSkipCommentsAndExclusions(t *testing.T) {
	cfg := strings.Join([]string{
		"# ssl_protocols SSLv3 TLSv1.0;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!3DES:!MD5:!SHA1;",
	}, "\n")
	g := BuildGraph(12, []Observation{{
		Kind: ObservationConfig,
		Text: cfg,
	}}, nil)

	if g.Nodes[nodeKey(NodeAlgorithm, "3des")] != nil {
		t.Fatalf("excluded !3DES should not trigger a finding")
	}
	if g.Nodes[nodeKey(NodeAlgorithm, "md5")] != nil {
		t.Fatalf("excluded !MD5 should not trigger a finding")
	}
	if g.Nodes[nodeKey(NodeAlgorithm, "sha1")] != nil {
		t.Fatalf("excluded !SHA1 should not trigger a finding")
	}
	if g.Nodes[nodeKey(NodeAlgorithm, "tls12")] == nil {
		t.Fatalf("expected enabled TLSv1.2 to be flagged")
	}
	if g.Nodes[nodeKey(NodeAlgorithm, "ecdsa")] == nil {
		t.Fatalf("expected enabled ECDHE cipher to be flagged")
	}
}
