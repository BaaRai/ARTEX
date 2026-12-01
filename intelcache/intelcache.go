package intelcache

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"unicode"
)

func PromptKey(model, profile, taskID, promptVersion string, messages ...string) string {
	fields := make([]string, 0, 4+len(messages))
	fields = append(fields, model, profile, taskID, promptVersion)
	fields = append(fields, messages...)
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}

func NormalizeQuery(s string) string {
	s = strings.Join(strings.Fields(strings.ToLower(s)), " ")
	return strings.TrimFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsPunct(r)
	})
}

func SemanticKey(namespace, query string) string {
	sum := sha256.Sum256([]byte(namespace + "\x00" + NormalizeQuery(query)))
	return hex.EncodeToString(sum[:])
}

type SemanticMatch struct {
	Key    string
	Answer string
	Score  float64
	Tokens int
}

type semanticEntry struct {
	key       string
	namespace string
	answer    string
	tokens    int
	terms     map[string]struct{}
}

type SemanticCache struct {
	mu        sync.RWMutex
	threshold float64
	entries   map[string]semanticEntry
	order     []string
}

func NewSemanticCache(threshold float64) *SemanticCache {
	if threshold <= 0 {
		threshold = 0.9
	}
	return &SemanticCache{
		threshold: threshold,
		entries:   make(map[string]semanticEntry),
	}
}

func (c *SemanticCache) Put(key, namespace, query, answer string, tokens int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]semanticEntry)
	}
	if _, exists := c.entries[key]; !exists {
		c.order = append(c.order, key)
	}
	c.entries[key] = semanticEntry{
		key:       key,
		namespace: namespace,
		answer:    answer,
		tokens:    tokens,
		terms:     tokenSet(query),
	}
}

func (c *SemanticCache) Get(namespace, query string) (SemanticMatch, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if exact, ok := c.entries[SemanticKey(namespace, query)]; ok && exact.namespace == namespace {
		return SemanticMatch{Key: exact.key, Answer: exact.answer, Score: 1, Tokens: exact.tokens}, true
	}
	threshold := c.threshold
	if threshold <= 0 {
		threshold = 0.9
	}
	terms := tokenSet(query)
	var best SemanticMatch
	found := false
	for _, key := range c.order {
		entry, ok := c.entries[key]
		if !ok || entry.namespace != namespace {
			continue
		}
		score := jaccard(terms, entry.terms)
		if score >= threshold && (!found || score > best.Score) {
			best = SemanticMatch{Key: entry.key, Answer: entry.answer, Score: score, Tokens: entry.tokens}
			found = true
		}
	}
	return best, found
}

func (c *SemanticCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

type PromptStats struct {
	Hits        int64
	Misses      int64
	SavedTokens int64
}

func (s *PromptStats) Record(hit bool, saved int) {
	if hit {
		s.Hits++
	} else {
		s.Misses++
	}
	s.SavedTokens += int64(saved)
}

func (s PromptStats) HitRate() float64 {
	total := s.Hits + s.Misses
	if total == 0 {
		return 0
	}
	return float64(s.Hits) / float64(total)
}

func tokenSet(query string) map[string]struct{} {
	terms := make(map[string]struct{})
	for _, term := range strings.Fields(NormalizeQuery(query)) {
		terms[term] = struct{}{}
	}
	return terms
}

func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	shared := 0
	for term := range a {
		if _, ok := b[term]; ok {
			shared++
		}
	}
	return float64(shared) / float64(len(a)+len(b)-shared)
}
