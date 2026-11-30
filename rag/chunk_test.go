package rag

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestChunkTextDefaults(t *testing.T) {
	words := make([]string, 450)
	for i := range words {
		words[i] = fmt.Sprintf("word%d", i)
	}
	text := strings.Join(words, " ")
	chunks := ChunkText("doc", text, 0, -1)
	if len(chunks) != 2 {
		t.Fatalf("chunks = %d, want 2", len(chunks))
	}
	if chunks[0].Text != strings.Join(words[:400], " ") {
		t.Fatal("unexpected first chunk")
	}
	if chunks[1].Text != strings.Join(words[350:], " ") {
		t.Fatal("unexpected second chunk")
	}
	for i, chunk := range chunks {
		if chunk.ID != "doc:"+fmt.Sprint(i) || chunk.Ordinal != i || chunk.DocID != "doc" {
			t.Fatalf("chunk %d metadata = %+v", i, chunk)
		}
		sum := sha256.Sum256([]byte(NormalizeText(chunk.Text)))
		if chunk.Hash != hex.EncodeToString(sum[:]) {
			t.Fatalf("chunk %d hash = %s", i, chunk.Hash)
		}
		if want := (len([]rune(chunk.Text)) + 3) / 4; chunk.Tokens != want {
			t.Fatalf("chunk %d tokens = %d, want %d", i, chunk.Tokens, want)
		}
	}
}

func TestChunkTextCustomOverlap(t *testing.T) {
	chunks := ChunkText("d", "one two three four five six seven eight nine ten", 5, 2)
	want := []string{
		"one two three four five",
		"four five six seven eight",
		"seven eight nine ten",
	}
	if len(chunks) != len(want) {
		t.Fatalf("chunks = %d, want %d", len(chunks), len(want))
	}
	for i := range want {
		if chunks[i].Text != want[i] {
			t.Fatalf("chunk %d = %q, want %q", i, chunks[i].Text, want[i])
		}
	}
}

func TestChunkTextDedupeAndEmpty(t *testing.T) {
	chunks := ChunkText("d", "same same same same same", 2, 1)
	if len(chunks) != 1 || chunks[0].ID != "d:0" || chunks[0].Ordinal != 0 {
		t.Fatalf("deduped chunks = %+v", chunks)
	}
	if chunks[0].Text != "same same" {
		t.Fatalf("deduped text = %q", chunks[0].Text)
	}
	if got := ChunkText("d", "   \n\t ", 5, 1); len(got) != 0 {
		t.Fatalf("empty chunks = %+v", got)
	}
}

func TestNormalizeAndTokenize(t *testing.T) {
	if got := NormalizeText("Hello, WORLD! 42\n café—tea"); got != "hello world 42 café tea" {
		t.Fatalf("normalize = %q", got)
	}
	want := []string{"hello", "world", "42", "café", "tea"}
	if got := Tokenize("A hello, WORLD! 42\n café—tea"); !reflect.DeepEqual(got, want) {
		t.Fatalf("tokenize = %q, want %q", got, want)
	}
	if got := Tokenize("über straße"); !reflect.DeepEqual(got, []string{"über", "straße"}) {
		t.Fatalf("unicode tokenize = %q", got)
	}
	if got := Tokenize("i 7 ab"); !reflect.DeepEqual(got, []string{"ab"}) {
		t.Fatalf("short tokenize = %q", got)
	}
}
