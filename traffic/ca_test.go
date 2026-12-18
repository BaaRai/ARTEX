//go:build unix

package traffic

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// The first Open creates the three CA files itself, at their modes and with a
// single link each, in go-mitmproxy's format (its own loader reads them back,
// with the same root); a second Open reuses them as they are.
func TestOpenCreatesCAFilesItself(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	caDir := filepath.Join(dir, "_ca")
	want := map[string]os.FileMode{caKeyName: 0o600, caCertName: 0o644, caCerName: 0o644}
	files := map[string][]byte{}
	for name, mode := range want {
		p := filepath.Join(caDir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != mode {
			t.Errorf("%s is %v, want a regular file at %o", name, fi.Mode(), mode)
		}
		if n := fi.Sys().(*syscall.Stat_t).Nlink; n != 1 {
			t.Errorf("%s has %d links", name, n)
		}
		if files[name], err = os.ReadFile(p); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(files[caCertName], files[caCerName]) {
		t.Error("the .pem and .cer certificates differ")
	}
	for name := range want {
		if strings.Contains(name, "mitmproxy") {
			t.Errorf("default CA filename %q still contains mitmproxy", name)
		}
	}
	ours, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	root := ours.GetRootCA()
	if root.Subject.CommonName != defaultCACN || len(root.Subject.Organization) != 1 || root.Subject.Organization[0] != defaultCAOrg {
		t.Errorf("CA subject = %q / %v, want %q / [%q]", root.Subject.CommonName, root.Subject.Organization, defaultCACN, defaultCAOrg)
	}
	if strings.Contains(strings.ToLower(root.Subject.String()), "mitmproxy") {
		t.Errorf("CA subject still mentions mitmproxy: %q", root.Subject.String())
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(files[caCertName]) {
		t.Fatal("no certificate in ca-cert.pem")
	}
	leaf, err := ours.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	lc, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lc.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.test"}); err != nil {
		t.Errorf("a host certificate does not verify against ca-cert.pem: %v", err)
	}

	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	for name := range want {
		b, err := os.ReadFile(filepath.Join(caDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, files[name]) {
			t.Errorf("a second Open changed %s", name)
		}
	}
}

// A CA go-mitmproxy created (an older version's data directory) is used as it is.
func TestOpenUsesExistingCA(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "_ca")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := cert.NewSelfSignCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	certBefore, err := os.ReadFile(filepath.Join(caDir, legacyCACertName))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if got := filepath.Base(tr.CACertPath()); got != legacyCACertName {
		t.Errorf("legacy CA cert path = %q, want %q", got, legacyCACertName)
	}
	ours, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ours.GetRootCA().Equal(old.GetRootCA()) {
		t.Error("Open replaced the existing CA")
	}
	if b, _ := os.ReadFile(filepath.Join(caDir, legacyCACertName)); !bytes.Equal(b, certBefore) {
		t.Error("Open rewrote the existing certificate")
	}
	// No neutral CA files are created beside a legacy CA.
	if _, err := os.Lstat(filepath.Join(caDir, caKeyName)); !os.IsNotExist(err) {
		t.Errorf("neutral CA key created beside legacy CA: %v", err)
	}
}

func TestOpenNeutralCAConfigurable(t *testing.T) {
	t.Setenv("ARTEX_CA_KEY_FILE", "root.pem")
	t.Setenv("ARTEX_CA_CERT_FILE", "root-cert.pem")
	t.Setenv("ARTEX_CA_CER_FILE", "root-cert.cer")
	t.Setenv("ARTEX_CA_COMMON_NAME", "Example Internal CA")
	t.Setenv("ARTEX_CA_ORGANIZATION", "Example Internal")
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	caDir := filepath.Join(dir, "_ca")
	for _, name := range []string{"root.pem", "root-cert.pem", "root-cert.cer"} {
		if _, err := os.Lstat(filepath.Join(caDir, name)); err != nil {
			t.Errorf("configured CA file %s: %v", name, err)
		}
	}
	if got := filepath.Base(tr.CACertPath()); got != "root-cert.pem" {
		t.Errorf("CACertPath = %q, want root-cert.pem", got)
	}
	ours, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	root := ours.GetRootCA()
	if root.Subject.CommonName != "Example Internal CA" || len(root.Subject.Organization) != 1 || root.Subject.Organization[0] != "Example Internal" {
		t.Errorf("configured CA subject = %q / %v", root.Subject.CommonName, root.Subject.Organization)
	}
}

// A key without its certificates (a start that stopped between the files) gets
// them back from the key.
func TestOpenRestoresMissingCertificates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	caDir := filepath.Join(dir, "_ca")
	want, err := os.ReadFile(filepath.Join(caDir, caCertName))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{caCertName, caCerName} {
		if err := os.Remove(filepath.Join(caDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	for _, name := range []string{caCertName, caCerName} {
		if b, err := os.ReadFile(filepath.Join(caDir, name)); err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s not restored from the key: %v", name, err)
		}
	}
}

// A certificate without its key is refused, not left beside a new key it does
// not match, and is not touched.
func TestOpenRefusesCertificateWithoutKey(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "_ca")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(caDir, caCertName)
	if err := os.WriteFile(p, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if tr, err := Open(dir, "127.0.0.1:0"); err == nil {
		tr.Close()
		t.Fatal("Open accepted a certificate without its key")
	} else {
		t.Logf("refused: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "stale" {
		t.Error("Open changed the stale certificate")
	}
	if _, err := os.Lstat(filepath.Join(caDir, caKeyName)); !os.IsNotExist(err) {
		t.Errorf("a key was created beside the stale certificate: %v", err)
	}
}
