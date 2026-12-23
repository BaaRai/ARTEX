package db

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

type knowledgeCacheEntry struct {
	key     string
	results []KnowledgeSearchResult
	expires time.Time
}
type knowledgeLRU struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	epoch uint64
	items map[string]*list.Element
	order *list.List
}

var sharedKnowledgeLRU = &knowledgeLRU{max: 512, ttl: 45 * time.Second, items: map[string]*list.Element{}, order: list.New()}

func knowledgeCacheKey(q KnowledgeSearchQuery, epoch uint64) string {
	payload, _ := json.Marshal(struct {
		Text, Source, Model, Hyperbolic string
		Limit                           int
		Center                          *int64
		Radius                          int64
		Embedding                       []float32
	}{q.Text, q.Source, q.Model, q.HyperbolicKey, q.Limit, q.HilbertCenter, q.HilbertRadius, q.Embedding})
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:]) + ":" + strconv.FormatUint(epoch, 10)
}

func (c *knowledgeLRU) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

func (c *knowledgeLRU) invalidate() {
	c.mu.Lock()
	c.epoch++
	c.mu.Unlock()
}

func (c *knowledgeLRU) get(key string) ([]KnowledgeSearchResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[key]
	if el == nil {
		return nil, false
	}
	entry := el.Value.(knowledgeCacheEntry)
	if time.Now().After(entry.expires) {
		c.order.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.order.MoveToFront(el)
	return append([]KnowledgeSearchResult{}, entry.results...), true
}

func (c *knowledgeLRU) put(key string, results []KnowledgeSearchResult, epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return
	}
	if el := c.items[key]; el != nil {
		el.Value = knowledgeCacheEntry{key: key, results: append([]KnowledgeSearchResult{}, results...), expires: time.Now().Add(c.ttl)}
		c.order.MoveToFront(el)
		return
	}
	el := c.order.PushFront(knowledgeCacheEntry{key: key, results: append([]KnowledgeSearchResult{}, results...), expires: time.Now().Add(c.ttl)})
	c.items[key] = el
	for c.order.Len() > c.max {
		last := c.order.Back()
		delete(c.items, last.Value.(knowledgeCacheEntry).key)
		c.order.Remove(last)
	}
}
