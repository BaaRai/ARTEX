package sandbox

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

const AuditCABundle = "access-ca-bundle.pem"
const AuditWorkerCA = "/etc/artex-egress/ca-bundle.pem"

// AuditCA is private to one task proxy. Only its public trust bundle is mounted
// into the worker; the signer and the audit spool stay on the proxy-only mount.
type AuditCA struct {
	cert   *x509.Certificate
	key    crypto.Signer
	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

func rootRead(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid audit file")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func rootWrite(root *os.Root, name string, data []byte, mode os.FileMode) error {
	f, err := root.OpenFile(name+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Rename(name+".tmp", name)
}

func certificateSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func OpenTaskAuditCA(dir string) (*AuditCA, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	certPEM, certErr := rootRead(root, "access-ca.pem", 64<<10)
	keyPEM, keyErr := rootRead(root, "access-ca-key.pem", 64<<10)
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		serial, err := certificateSerial()
		if err != nil {
			return nil, err
		}
		template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ARTEX task audit CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
		if err := rootWrite(root, "access-ca-key.pem", keyPEM, 0600); err != nil {
			return nil, err
		}
		if err := rootWrite(root, "access-ca.pem", certPEM, 0644); err != nil {
			return nil, err
		}
	} else if certErr != nil || keyErr != nil {
		return nil, errors.New("task audit CA is incomplete or unreadable")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || !cert.IsCA || time.Now().After(cert.NotAfter) {
		return nil, errors.New("invalid or expired task audit CA")
	}
	// Keep the system roots for clients that also use local TLS or opaque SOCKS.
	bundle, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	bundle = append(append(bundle, '\n'), certPEM...)
	if err := rootWrite(root, AuditCABundle, bundle, 0644); err != nil {
		return nil, err
	}
	return &AuditCA{cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func (ca *AuditCA) certificate(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cert := ca.leaves[host]; cert != nil && time.Now().Before(cert.Leaf.NotAfter.Add(-time.Minute)) {
		return cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := certificateSerial()
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(24 * time.Hour)
	if expires.After(ca.cert.NotAfter) {
		expires = ca.cert.NotAfter
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if len(ca.leaves) >= 256 {
		ca.leaves = map[string]*tls.Certificate{}
	}
	ca.leaves[host] = cert
	return cert, nil
}
