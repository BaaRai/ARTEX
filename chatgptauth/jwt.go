package chatgptauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

type idClaims struct {
	Issuer    string          `json:"iss"`
	Audience  json.RawMessage `json:"aud"`
	Subject   string          `json:"sub"`
	Nonce     string          `json:"nonce"`
	Email     string          `json:"email"`
	Expires   int64           `json:"exp"`
	Issued    int64           `json:"iat"`
	NotBefore int64           `json:"nbf"`
}

type jwk struct {
	KID string   `json:"kid"`
	KTY string   `json:"kty"`
	ALG string   `json:"alg"`
	Use string   `json:"use"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X5C []string `json:"x5c"`
}

// validateIDToken accepts only an OpenAI-signed RS256 ID token for the issued
// client. It does not trust the JWT header's URL or embedded key material.
func (m *Manager) validateIDToken(ctx context.Context, token, clientID, nonce string) (idClaims, error) {
	var claims idClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("invalid ChatGPT ID token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, errors.New("invalid ChatGPT ID token")
	}
	var header struct{ ALG, KID string }
	if json.Unmarshal(headerBytes, &header) != nil || header.ALG != "RS256" || header.KID == "" {
		return claims, errors.New("unsupported ChatGPT ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, errors.New("invalid ChatGPT ID token")
	}
	if err = json.Unmarshal(payload, &claims); err != nil {
		return claims, errors.New("invalid ChatGPT ID token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, errors.New("invalid ChatGPT ID token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.jwksURL, nil)
	if err != nil {
		return claims, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return claims, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return claims, fmt.Errorf("ChatGPT signing keys unavailable (HTTP %d)", resp.StatusCode)
	}
	var keys struct {
		Keys []jwk `json:"keys"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&keys); err != nil {
		return claims, errors.New("invalid ChatGPT signing keys")
	}
	var pub *rsa.PublicKey
	for _, key := range keys.Keys {
		if key.KID != header.KID || key.KTY != "RSA" || (key.ALG != "" && key.ALG != "RS256") || (key.Use != "" && key.Use != "sig") {
			continue
		}
		pub, err = rsaKey(key)
		if err != nil {
			return claims, err
		}
		break
	}
	if pub == nil {
		return claims, errors.New("ChatGPT signing key not found")
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], sig) != nil {
		return claims, errors.New("invalid ChatGPT ID token signature")
	}
	if claims.Issuer != issuer || claims.Subject == "" || claims.Nonce != nonce {
		return claims, errors.New("ChatGPT ID token claims mismatch")
	}
	var aud string
	if json.Unmarshal(claims.Audience, &aud) != nil {
		var list []string
		if json.Unmarshal(claims.Audience, &list) != nil || len(list) != 1 {
			return claims, errors.New("invalid ChatGPT ID token audience")
		}
		aud = list[0]
	}
	if aud != clientID {
		return claims, errors.New("ChatGPT ID token audience mismatch")
	}
	now := time.Now().Unix()
	if claims.Expires <= now || claims.Issued > now+60 || claims.NotBefore > now+60 {
		return claims, errors.New("expired or premature ChatGPT ID token")
	}
	return claims, nil
}

func rsaKey(key jwk) (*rsa.PublicKey, error) {
	if key.N != "" && key.E != "" {
		n, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			return nil, errors.New("invalid ChatGPT JWK")
		}
		e, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			return nil, errors.New("invalid ChatGPT JWK")
		}
		if len(n) < 256 || len(e) > 4 || len(e) == 0 {
			return nil, errors.New("invalid ChatGPT JWK")
		}
		exponent := new(big.Int).SetBytes(e)
		if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > 1<<31-1 {
			return nil, errors.New("invalid ChatGPT JWK")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}, nil
	}
	if len(key.X5C) > 0 {
		der, err := base64.StdEncoding.DecodeString(key.X5C[0])
		if err != nil {
			return nil, errors.New("invalid ChatGPT JWKS certificate")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("invalid ChatGPT JWKS certificate")
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("unsupported ChatGPT signing key")
		}
		return pub, nil
	}
	return nil, errors.New("invalid ChatGPT JWK")
}

func (m *Manager) AccessToken(ctx context.Context) (string, error) { return m.Token(ctx) }
