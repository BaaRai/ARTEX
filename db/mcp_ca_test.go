package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testCAPEM generates one self-signed CA certificate for the ca_cert tests.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "artex-db-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The operator's CA certificate is validated at save time and round-trips
// through ListMCP (F7).
func TestMCPServerCACertRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered first so it runs LAST: the fixture cleanups below need the
	// connection still open.
	t.Cleanup(func() { _ = d.Close() })
	_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name='t-ca-mcp'`)
	if _, err := d.SaveMCP(&MCPServer{Name: "t-ca-mcp", Transport: "http", URL: "https://example.test/mcp", CACert: "not a certificate"}); err == nil {
		t.Fatal("invalid CA PEM was accepted")
	}
	ca := testCAPEM(t)
	id, err := d.SaveMCP(&MCPServer{Name: "t-ca-mcp", Transport: "http", URL: "https://example.test/mcp", CACert: ca, EagerSchema: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteMCP(id) })

	all, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			if m.CACert != strings.TrimSpace(ca) { // SaveMCP trims the trailing newline
				t.Fatalf("CA cert not round-tripped: got %d bytes", len(m.CACert))
			}
			if !m.EagerSchema {
				t.Fatal("eager_schema not round-tripped")
			}
			return
		}
	}
	t.Fatal("saved MCP server not found")
}
