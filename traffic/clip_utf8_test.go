package traffic

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipUTF8(t *testing.T) {
	const notice = "\n... [truncated, "
	tests := []struct {
		name string
		s    string
		max  int
	}{
		{name: "two-byte rune", s: "abcé", max: 4},
		{name: "three-byte rune", s: "abc漢", max: 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clip(tt.s, tt.max)
			if !utf8.ValidString(got) {
				t.Fatalf("clip returned invalid UTF-8: %q", got)
			}
			cut := strings.Index(got, notice)
			if cut < 0 {
				t.Fatalf("clip result missing truncation notice: %q", got)
			}
			if cut > tt.max {
				t.Fatalf("clipped prefix is %d bytes, want at most %d", cut, tt.max)
			}
		})
	}

	const short = "café"
	if got := clip(short, len(short)); got != short {
		t.Fatalf("clip changed an in-limit string: got %q, want %q", got, short)
	}
}

func TestClipRawUTF8KeepsBlobPointer(t *testing.T) {
	const pointer = "\n…[truncated] @blob sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef (len=42)"
	got := clipRaw("abc漢tail"+pointer, 4)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "[preview truncated; read the full body with traffic_blob]") {
		t.Fatalf("clipRaw result missing preview truncation notice: %q", got)
	}
	if !strings.HasSuffix(got, pointer) {
		t.Fatalf("clipRaw did not preserve blob pointer: %q", got)
	}
}

func TestClipRawUTF8WithoutBlobPointer(t *testing.T) {
	got := clipRaw("abcé", 4)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
}
