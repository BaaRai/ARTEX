package rag

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Chunk struct {
	ID      string
	DocID   string
	Ordinal int
	Text    string
	Tokens  int
	Hash    string
}

type Result struct {
	Chunk
	Score float64
}

func NormalizeText(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteByte(' ')
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func Tokenize(s string) []string {
	fields := strings.Fields(NormalizeText(s))
	tokens := make([]string, 0, len(fields))
	for _, field := range fields {
		if utf8.RuneCountInString(field) >= 2 {
			tokens = append(tokens, field)
		}
	}
	return tokens
}

func ChunkText(docID, text string, maxTokens, overlap int) []Chunk {
	if maxTokens <= 0 {
		maxTokens = 400
	}
	if overlap < 0 {
		overlap = 50
	}
	if overlap >= maxTokens {
		overlap = maxTokens - 1
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	step := maxTokens - overlap
	if step <= 0 {
		step = 1
	}
	chunks := make([]Chunk, 0, 1+len(words)/step)
	previousHash := ""
	for start := 0; start < len(words); start += step {
		end := start + maxTokens
		if end > len(words) {
			end = len(words)
		}
		body := strings.Join(words[start:end], " ")
		hash := hashText(body)
		if hash != previousHash {
			chunks = append(chunks, Chunk{
				ID:      docID + ":" + strconv.Itoa(len(chunks)),
				DocID:   docID,
				Ordinal: len(chunks),
				Text:    body,
				Tokens:  (utf8.RuneCountInString(body) + 3) / 4,
				Hash:    hash,
			})
			previousHash = hash
		}
		if end == len(words) {
			break
		}
	}
	return chunks
}

func hashText(s string) string {
	sum := sha256.Sum256([]byte(NormalizeText(s)))
	return hex.EncodeToString(sum[:])
}
