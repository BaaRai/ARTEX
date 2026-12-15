package fingerprint

// Temporary probe: captures the first bytes the standard library sends after an
// h2 ALPN negotiation, so the SETTINGS/WINDOW_UPDATE defaults can be compared
// against a real browser before designing the rewrite.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func probeTLSCfg(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2"}}
}

func TestProbeH2ClientFirstBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, probeTLSCfg(t))
	defer tlsLn.Close()

	captured := make(chan []byte, 1)
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			captured <- nil
			return
		}
		defer conn.Close()
		tconn := conn.(*tls.Conn)
		if err := tconn.Handshake(); err != nil {
			captured <- nil
			return
		}
		buf := make([]byte, 512)
		_ = tconn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := tconn.Read(buf)
		captured <- buf[:n]
	}()

	tr := Transport(Direct(), nil, true)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	if _, err := client.Get("https://" + tlsLn.Addr().String() + "/"); err != nil {
		t.Logf("request error (expected, server just reads): %v", err)
	}

	select {
	case b := <-captured:
		if b == nil {
			t.Fatal("accept/handshake failed")
		}
		fmt.Printf("PROBE first %d bytes:\n%s\n", len(b), hex.Dump(b))
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for client bytes")
	}
}
