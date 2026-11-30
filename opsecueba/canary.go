package opsecueba

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type CanaryToken struct {
	ID        int64     `json:"id,omitempty"`
	Tag       string    `json:"tag"`
	Value     string    `json:"value"`
	SecretRef string    `json:"secret_ref,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type CanaryHit struct {
	ID       int64     `json:"id,omitempty"`
	CanaryID int64     `json:"canary_id"`
	Tag      string    `json:"tag"`
	Value    string    `json:"value"`
	Source   string    `json:"source"`
	Location string    `json:"location,omitempty"`
	Excerpt  string    `json:"excerpt,omitempty"`
	At       time.Time `json:"at"`
}

var canaryTagRE = regexp.MustCompile(`[^a-z0-9_-]+`)
var canaryValueRE = regexp.MustCompile(`^opsec-([a-z0-9_-]+)-([0-9a-f]+)-([0-9a-f]{10})$`)

func Mint(secret, tag string, sequence int64) CanaryToken {
	slug := strings.ToLower(strings.TrimSpace(tag))
	if slug == "" {
		slug = "asset"
	}
	slug = canaryTagRE.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%s:%d", slug, sequence)
	suffix := hex.EncodeToString(mac.Sum(nil))[:10]
	sequenceHex := strconv.FormatInt(sequence, 16)
	status := "active"
	return CanaryToken{
		Tag: slug, Value: "opsec-" + slug + "-" + sequenceHex + "-" + suffix, SecretRef: "local-hmac",
		Status: status, CreatedAt: time.Now().UTC(),
	}
}

func Verify(token CanaryToken, secret string) bool {
	parts := canaryValueRE.FindStringSubmatch(token.Value)
	if len(parts) != 4 || parts[1] != token.Tag {
		return false
	}
	sequence, err := strconv.ParseInt(parts[2], 16, 64)
	if err != nil {
		return false
	}
	expected := Mint(secret, token.Tag, sequence)
	return hmac.Equal([]byte(token.Value), []byte(expected.Value))
}

func Check(text string, tokens []CanaryToken, source, location string) []CanaryHit {
	hits := make([]CanaryHit, 0)
	if strings.TrimSpace(text) == "" {
		return hits
	}
	now := time.Now().UTC()
	for _, token := range tokens {
		if token.Status != "" && token.Status != "active" {
			continue
		}
		index := strings.Index(text, token.Value)
		if index < 0 {
			continue
		}
		start := index - 24
		if start < 0 {
			start = 0
		}
		end := index + len(token.Value) + 24
		if end > len(text) {
			end = len(text)
		}
		excerpt := strings.ReplaceAll(text[start:end], token.Value, "[CANARY]")
		excerpt = strings.Join(strings.Fields(excerpt), " ")
		hits = append(hits, CanaryHit{
			CanaryID: token.ID, Tag: token.Tag, Value: token.Value, Source: source,
			Location: location, Excerpt: excerpt, At: now,
		})
	}
	return hits
}
