package chatgptplan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const credentialPrefix = "enc:v1:"
const credentialAAD = "chatgptplan.credentials"

// sealCredential uses a key derived from ARTEX's at-rest secret key. On
// Windows, DPAPI adds OS-user protection around this authenticated envelope.
func sealCredential(key, plain []byte) ([]byte, error) {
	if len(key) != 32 || len(plain) == 0 {
		return nil, errors.New("ChatGPT credential encryption key or record unavailable")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := aead.Seal(nonce, nonce, plain, []byte(credentialAAD))
	return osSealCredential([]byte(credentialPrefix + base64.StdEncoding.EncodeToString(ciphertext)))
}

// unsealCredential accepts an old JSON record only for a one-time migration.
// Callers must rewrite it with sealCredential before using it.
func unsealCredential(key, data []byte) ([]byte, bool, error) {
	if len(key) != 32 {
		return nil, false, errors.New("ChatGPT credential encryption key unavailable")
	}
	protected, err := osUnsealCredential(data)
	if err != nil {
		return nil, false, fmt.Errorf("unprotect ChatGPT credentials: %w", err)
	}
	if !bytes.HasPrefix(protected, []byte(credentialPrefix)) {
		trimmed := bytes.TrimSpace(protected)
		if len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed) {
			return protected, true, nil
		}
		return nil, false, errors.New("invalid ChatGPT credential envelope")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(string(protected), credentialPrefix))
	if err != nil {
		return nil, false, errors.New("invalid ChatGPT credential envelope")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false, err
	}
	if len(raw) < aead.NonceSize() {
		return nil, false, errors.New("invalid ChatGPT credential envelope")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(credentialAAD))
	if err != nil {
		return nil, false, errors.New("ChatGPT credential authentication failed")
	}
	return plain, false, nil
}
