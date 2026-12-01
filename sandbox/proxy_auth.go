package sandbox

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"os"
	"regexp"
)

var proxyTokenRE = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// Task credentials persist across proxy restarts and scope changes, and are
// never stored in the workspace or exposed in Docker labels/audit records.
func taskProxyToken(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	raw, err := rootRead(root, "proxy-auth", 128)
	if os.IsNotExist(err) {
		token := rand.Text()
		if err := rootWrite(root, "proxy-auth", []byte(token), 0600); err != nil {
			return "", err
		}
		return token, nil
	}
	if err != nil {
		return "", err
	}
	token := string(raw)
	if !proxyTokenRE.MatchString(token) {
		return "", errors.New("invalid task proxy credential")
	}
	return token, nil
}

func (p *EgressProxy) authorizedProxy(header string) bool {
	if p.ProxyToken == "" {
		return true
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("artex:"+p.ProxyToken))
	return subtle.ConstantTimeCompare([]byte(header), []byte(want)) == 1
}
