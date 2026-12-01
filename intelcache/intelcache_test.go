package intelcache

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"sync"
	"testing"
)

func TestPromptKeyStability(t *testing.T) {
	key := PromptKey("gpt-4o", "default", "task-1", "v2", "system", "user")
	if again := PromptKey("gpt-4o", "default", "task-1", "v2", "system", "user"); again != key {
		t.Fatalf("unstable key: %s != %s", key, again)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{"gpt-4o", "default", "task-1", "v2", "system", "user"}, "\x00")))
	if want := hex.EncodeToString(sum[:]); key != want {
		t.Fatalf("key = %s, want %s", key, want)
	}
	if len(key) != 64 {
		t.Fatalf("key length = %d", len(key))
	}
	variants := []string{
		PromptKey("gpt-4o", "default", "task-1", "v2"),
		PromptKey("gpt-4o", "default", "task-1", "v2", "user", "system"),
		PromptKey("gpt-4o", "default", "task-1", "v3", "system", "user"),
		PromptKey("gpt-4o", "default", "task-2", "v2", "system", "user"),
		PromptKey("gpt-4o", "strict", "task-1", "v2", "system", "user"),
		PromptKey("a", "b", "c", "d", "xy"),
	}
	for _, variant := range variants {
		if variant == key {
			t.Fatalf("different inputs produced the same key: %s", key)
		}
	}
	if PromptKey("a", "b", "c", "d", "xy") == PromptKey("a", "b", "c", "dx", "y") {
		t.Fatal("separator did not distinguish adjacent fields")
	}
}

func TestNormalizeQuery(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"   ", ""},
		{"  Hello,   WORLD!!  ", "hello, world"},
		{"The\tQuick\nBrown  Fox", "the quick brown fox"},
		{"!!!What is ARTEX???!!!", "what is artex"},
		{"___hello___", "hello"},
		{"C++ and Go", "c++ and go"},
		{"well... done", "well... done"},
	}
	for _, tc := range cases {
		if got := NormalizeQuery(tc.in); got != tc.want {
			t.Errorf("NormalizeQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSemanticKey(t *testing.T) {
	key := SemanticKey("runbook", "  What is ARTEX???  ")
	if again := SemanticKey("runbook", "what is artex"); again != key {
		t.Fatalf("normalized queries produced different keys: %s != %s", key, again)
	}
	sum := sha256.Sum256([]byte("runbook\x00what is artex"))
	if want := hex.EncodeToString(sum[:]); key != want {
		t.Fatalf("key = %s, want %s", key, want)
	}
	if other := SemanticKey("other", "what is artex"); other == key {
		t.Fatal("namespace did not affect key")
	}
}

func TestSemanticCacheExact(t *testing.T) {
	cache := NewSemanticCache(0)
	key := SemanticKey("ops", "How do I reset the password?")
	cache.Put(key, "ops", "How do I reset the password?", "Use the reset portal.", 37)
	if cache.Len() != 1 {
		t.Fatalf("Len() = %d", cache.Len())
	}
	got, ok := cache.Get("ops", "  how   do i reset the password?? ")
	if !ok {
		t.Fatal("exact normalized key missed")
	}
	if got.Key != key || got.Answer != "Use the reset portal." || got.Score != 1 || got.Tokens != 37 {
		t.Fatalf("unexpected match: %+v", got)
	}
	cache.Put(key, "ops", "How do I reset the password?", "Use the new portal.", 41)
	if cache.Len() != 1 {
		t.Fatalf("overwrite changed Len() to %d", cache.Len())
	}
	got, ok = cache.Get("ops", "how do i reset the password")
	if !ok || got.Answer != "Use the new portal." || got.Tokens != 41 {
		t.Fatalf("overwrite not visible: %+v %v", got, ok)
	}
}

func TestSemanticCacheSimilar(t *testing.T) {
	query := "deploy model to azure"
	answer := "Use the deploy guide."
	cache := NewSemanticCache(0.6)
	cache.Put(SemanticKey("ops", query), "ops", query, answer, 12)
	got, ok := cache.Get("ops", "deploy model to the azure cloud")
	if !ok {
		t.Fatal("similar query missed")
	}
	if got.Answer != answer || got.Tokens != 12 || math.Abs(got.Score-2.0/3.0) > 1e-9 {
		t.Fatalf("unexpected match: %+v", got)
	}
	for _, threshold := range []float64{0, -1} {
		defaultCache := NewSemanticCache(threshold)
		defaultCache.Put(SemanticKey("ops", query), "ops", query, answer, 12)
		if _, ok := defaultCache.Get("ops", "deploy model to the azure cloud"); ok {
			t.Fatalf("threshold %v did not default to 0.9", threshold)
		}
		if _, ok := defaultCache.Get("ops", query); !ok {
			t.Fatalf("threshold %v lost exact matches", threshold)
		}
	}
}

func TestSemanticCacheMiss(t *testing.T) {
	empty := NewSemanticCache(0.9)
	if got, ok := empty.Get("ops", "anything"); ok || got != (SemanticMatch{}) {
		t.Fatalf("empty cache returned a match: %+v %v", got, ok)
	}
	cache := NewSemanticCache(0.9)
	query := "deploy model to azure"
	cache.Put(SemanticKey("ops", query), "ops", query, "Use the deploy guide.", 12)
	if got, ok := cache.Get("ops", "unrelated words about billing"); ok || got != (SemanticMatch{}) {
		t.Fatalf("unrelated query returned a match: %+v %v", got, ok)
	}
	if got, ok := cache.Get("dev", query); ok || got != (SemanticMatch{}) {
		t.Fatalf("namespace leaked a match: %+v %v", got, ok)
	}
}

func TestSemanticCacheConcurrentAccess(t *testing.T) {
	cache := NewSemanticCache(0.9)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			query := "query number " + string(rune('a'+i))
			cache.Put(SemanticKey("ops", query), "ops", query, "answer", i)
			cache.Get("ops", query)
			cache.Len()
		}(i)
	}
	wg.Wait()
	if cache.Len() != 16 {
		t.Fatalf("Len() = %d", cache.Len())
	}
}

func TestPromptStats(t *testing.T) {
	var stats PromptStats
	if rate := stats.HitRate(); rate != 0 {
		t.Fatalf("empty HitRate() = %v", rate)
	}
	stats.Record(true, 25)
	stats.Record(true, 5)
	stats.Record(false, 0)
	if stats.Hits != 2 || stats.Misses != 1 || stats.SavedTokens != 30 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if rate := stats.HitRate(); math.Abs(rate-2.0/3.0) > 1e-9 {
		t.Fatalf("HitRate() = %v", rate)
	}
	stats.Record(false, 0)
	if stats.Hits != 2 || stats.Misses != 2 || stats.SavedTokens != 30 {
		t.Fatalf("unexpected stats after miss: %+v", stats)
	}
	if rate := stats.HitRate(); math.Abs(rate-0.5) > 1e-9 {
		t.Fatalf("HitRate() = %v", rate)
	}
}
