package sandbox

import (
	"strings"
	"testing"
)

func TestParseWorkerMemoryLimit(t *testing.T) {
	const GiB = int64(1) << 30
	const MiB = int64(1) << 20

	ok := map[string]int64{
		"":            DefaultWorkerMemoryBytes, // unset keeps the 2 GiB default
		"   ":         DefaultWorkerMemoryBytes,
		"0":           DefaultWorkerMemoryBytes, // zero is the unset value
		"0g":          DefaultWorkerMemoryBytes,
		"unlimited":   WorkerMemoryUnlimited,
		"UNLIMITED":   WorkerMemoryUnlimited,
		" Unlimited ": WorkerMemoryUnlimited,
		"2g":          2 * GiB,
		"2G":          2 * GiB,
		"2gi":         2 * GiB,
		"2gib":        2 * GiB,
		"4G":          4 * GiB,
		"512m":        512 * MiB,
		"512M":        512 * MiB,
		"512mb":       512 * MiB,
		"512mib":      512 * MiB,
		"2147483648":  2 * GiB,                   // plain bytes
		"1.5g":        int64(1.5 * float64(GiB)), // decimal specs
		"0.5g":        512 * MiB,
		"1.1g":        1181116006, // int64(1.1 GiB), truncated
		"1536m":       int64(1.5 * float64(GiB)),
		"256m":        MinWorkerMemoryBytes,
		"64g":         MaxWorkerMemoryBytes,
	}
	for spec, want := range ok {
		got, err := ParseWorkerMemoryLimit(spec)
		if err != nil || got != want {
			t.Errorf("ParseWorkerMemoryLimit(%q) = %d, %v; want %d", spec, got, err, want)
		}
	}

	bad := []string{
		"255m",                  // below the minimum
		"65g",                   // above the maximum
		"-4g",                   // negative
		"4x",                    // unknown suffix
		"4 gib",                 // space before the suffix
		"abc",                   // not a size
		"g",                     // no digits
		".5g",                   // no leading digits
		"1.2.3g",                // two decimal points
		"4.5.5m",                // two decimal points
		"99999999999999999999g", // overflows before the maximum check
		strings.Repeat("1", 33), // longer than the spec guard
	}
	for _, spec := range bad {
		if got, err := ParseWorkerMemoryLimit(spec); err == nil {
			t.Errorf("ParseWorkerMemoryLimit(%q) = %d, nil; want an error", spec, got)
		}
	}
	// "0.0g" is zero times the multiplier: the unset value, not an error.
	if got, err := ParseWorkerMemoryLimit("0.0g"); err != nil || got != DefaultWorkerMemoryBytes {
		t.Errorf("ParseWorkerMemoryLimit(\"0.0g\") = %d, %v; want the default", got, err)
	}
}

func TestFormatWorkerMemory(t *testing.T) {
	const GiB = int64(1) << 30
	const MiB = int64(1) << 20

	bytes := [][2]string{
		{"unlimited", FormatWorkerMemoryBytes(WorkerMemoryUnlimited)},
		{"2g", FormatWorkerMemoryBytes(2 * GiB)},
		{"4g", FormatWorkerMemoryBytes(4 * GiB)},
		{"512m", FormatWorkerMemoryBytes(512 * MiB)},
		{"1536", FormatWorkerMemoryBytes(1536)},
		{"1074790401", FormatWorkerMemoryBytes(1074790401)}, // 1 GiB + 1 byte
	}
	for _, c := range bytes {
		if c[0] != c[1] {
			t.Errorf("FormatWorkerMemoryBytes = %q, want %q", c[1], c[0])
		}
	}

	quantity := [][2]string{
		{"unlimited", FormatWorkerMemoryQuantity(WorkerMemoryUnlimited)},
		{"2Gi", FormatWorkerMemoryQuantity(2 * GiB)},
		{"512Mi", FormatWorkerMemoryQuantity(512 * MiB)},
		{"1536", FormatWorkerMemoryQuantity(1536)},
	}
	for _, c := range quantity {
		if c[0] != c[1] {
			t.Errorf("FormatWorkerMemoryQuantity = %q, want %q", c[1], c[0])
		}
	}

	// Round trip: a canonical spec parses back to the same limit. A spec
	// below the minimum cannot round-trip (the parser refuses it), and the
	// effective limit never sits below the minimum.
	for _, n := range []int64{WorkerMemoryUnlimited, 2 * GiB, 512 * MiB, 4 * GiB} {
		spec := FormatWorkerMemoryBytes(n)
		got, err := ParseWorkerMemoryLimit(spec)
		if err != nil || got != n {
			t.Errorf("round trip %d -> %q -> %d, %v", n, spec, got, err)
		}
	}
}

func TestParseKubeMemoryQuantity(t *testing.T) {
	const GiB = int64(1) << 30
	const MiB = int64(1) << 20

	ok := map[string]int64{
		"":           DefaultWorkerMemoryBytes,
		"unlimited":  WorkerMemoryUnlimited,
		"Unlimited":  WorkerMemoryUnlimited,
		"2Gi":        2 * GiB,
		"512Mi":      512 * MiB,
		"1073741824": 1 * GiB,
		"0.5Gi":      512 * MiB, // the decimal quantity the strict grammar used to refuse
		"1.5Gi":      int64(1.5 * float64(GiB)),
		"1500Mi":     1500 * MiB,
		"2G":         2_000_000_000, // decimal powers are case-sensitive in Kubernetes
		"512Ki":      512 * 1024,
		"1Ti":        1 << 40,
	}
	for q, want := range ok {
		got, err := ParseKubeMemoryQuantity(q)
		if err != nil || got != want {
			t.Errorf("ParseKubeMemoryQuantity(%q) = %d, %v; want %d", q, got, err, want)
		}
	}
	for _, q := range []string{"2Xg", "Gi", "abc", "2g", "2gi", "2Gib", "99999999999999999999g"} {
		if got, err := ParseKubeMemoryQuantity(q); err == nil {
			t.Errorf("ParseKubeMemoryQuantity(%q) = %d, nil; want an error", q, got)
		}
	}
}

func TestParseWorkerMemorySpec(t *testing.T) {
	const GiB = int64(1) << 30
	boot := 4 * GiB

	// "" keeps the boot value; a size or "unlimited" replaces it; "0" is the
	// unset value and keeps the built-in default even under a boot override.
	cases := []struct {
		spec string
		want int64
	}{
		{"", boot},
		{"   ", boot},
		{"0", DefaultWorkerMemoryBytes},
		{"4g", 4 * GiB},
		{"1.5g", int64(1.5 * float64(GiB))},
		{"unlimited", WorkerMemoryUnlimited},
	}
	for _, c := range cases {
		got, err := parseWorkerMemorySpec(c.spec, boot)
		if err != nil || got != c.want {
			t.Errorf("parseWorkerMemorySpec(%q) = %d, %v; want %d", c.spec, got, err, c.want)
		}
	}
	for _, spec := range []string{"abc", "0.5x", "1.2.3g"} {
		if _, err := parseWorkerMemorySpec(spec, boot); err == nil {
			t.Errorf("parseWorkerMemorySpec(%q) accepted", spec)
		}
	}
}
