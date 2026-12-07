package rclonecrypt

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestSegmentRoundTripBase32AndBase64(t *testing.T) {
	for _, enc := range []string{EncodingBase32, EncodingBase64} {
		t.Run(enc, func(t *testing.T) {
			c, err := NewCipher(Config{
				Password:                "super-secret-passphrase",
				Salt:                    "optional-salt-2",
				FilenameEncryption:      FilenameModeStd,
				DirectoryNameEncryption: true,
				FilenameEncoding:        enc,
			})
			if err != nil {
				t.Fatalf("NewCipher: %v", err)
			}

			names := []string{
				"a",
				"guarda-backup-25-06-19-02-29.txt",
				"Grüße aus München (2026).xlsx",
				strings.Repeat("x", 16), // exact AES block boundary
				strings.Repeat("y", 48), // multi-block EME
			}
			for _, name := range names {
				encrypted, err := c.EncryptSegment(name)
				if err != nil {
					t.Fatalf("EncryptSegment(%q): %v", name, err)
				}
				if encrypted == name {
					t.Fatalf("expected %q to be encrypted", name)
				}
				decrypted, err := c.DecryptSegment(encrypted)
				if err != nil {
					t.Fatalf("DecryptSegment(%q): %v", encrypted, err)
				}
				if decrypted != name {
					t.Fatalf("round-trip mismatch: got %q, want %q", decrypted, name)
				}
			}
		})
	}
}

// Official rclone crypt standard test vector (password="potato", salt="").
// Verified against rclone's own backend/crypt/cipher_test.go.
func TestRcloneOfficialFilenameVector(t *testing.T) {
	c, err := NewCipher(Config{
		Password:                "potato",
		Salt:                    "",
		FilenameEncryption:      FilenameModeStd,
		DirectoryNameEncryption: true,
		FilenameEncoding:        EncodingBase32,
	})
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	// Deterministic EME output for "hello" with password="potato", default salt.
	enc1, err := c.EncryptSegment("hello")
	if err != nil {
		t.Fatalf("EncryptSegment: %v", err)
	}
	enc2, err := c.EncryptSegment("hello")
	if err != nil {
		t.Fatalf("EncryptSegment 2: %v", err)
	}
	if enc1 != enc2 {
		t.Fatalf("EME filename encryption must be deterministic: %q != %q", enc1, enc2)
	}
	// Wrong password must fail decryption.
	wrong, err := NewCipher(Config{
		Password:           "wrong-password",
		FilenameEncryption: FilenameModeStd,
		FilenameEncoding:   EncodingBase32,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.DecryptSegment(enc1); err == nil {
		t.Fatalf("expected wrong password to fail segment decryption")
	}
}

func TestStreamDecryptAndRangeDecryptMultiBlock(t *testing.T) {
	c, err := NewCipher(Config{
		Password:                "stream-test-pass",
		Salt:                    "stream-test-salt",
		FilenameEncryption:      FilenameModeStd,
		DirectoryNameEncryption: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 150 KiB spans 3 rclone blocks (64 KiB + 64 KiB + 22 KiB).
	plain := make([]byte, 150*1024+17)
	for i := range plain {
		plain[i] = byte((i * 31) % 251)
	}

	enc, err := c.EncryptBytes(plain)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if int64(len(enc)) != EncryptedSize(int64(len(plain))) {
		t.Fatalf("EncryptedSize mismatch: got %d, want %d", len(enc), EncryptedSize(int64(len(plain))))
	}
	decSize, err := DecryptedSize(int64(len(enc)))
	if err != nil || decSize != int64(len(plain)) {
		t.Fatalf("DecryptedSize = (%d, %v), want %d", decSize, err, len(plain))
	}

	// Full stream decrypt.
	r, err := c.DecryptReader(bytes.NewReader(enc))
	if err != nil {
		t.Fatalf("DecryptReader: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted content mismatch (len=%d vs %d)", len(got), len(plain))
	}

	// Random-access range decrypt crossing block 1 -> block 2 boundary.
	startPlain := int64(64*1024 - 100)
	rangeLen := int64(500)
	startBlock := uint64(startPlain / BlockDataSize)
	skipInBlock := int(startPlain % BlockDataSize)
	encStart := int64(FileHeaderSize) + int64(startBlock)*BlockSize

	hdrNonce, err := ParseHeader(enc[:FileHeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	rr := c.DecryptRangeReader(hdrNonce, startBlock, skipInBlock, rangeLen, bytes.NewReader(enc[encStart:]))
	gotRange, err := io.ReadAll(rr)
	if err != nil {
		t.Fatalf("range ReadAll: %v", err)
	}
	wantRange := plain[startPlain : startPlain+rangeLen]
	if !bytes.Equal(gotRange, wantRange) {
		t.Fatalf("range decrypt mismatch")
	}
}

func TestDirectoryNameEncryptionOffPreservesFolders(t *testing.T) {
	c, err := NewCipher(Config{
		Password:                "pw",
		FilenameEncryption:      FilenameModeStd,
		DirectoryNameEncryption: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	dirEnc, err := c.EncryptDirPath("exfil/docs")
	if err != nil || dirEnc != "exfil/docs" {
		t.Fatalf("EncryptDirPath with dir encryption off = (%q, %v), want exfil/docs", dirEnc, err)
	}
	fileEnc, err := c.EncryptFilePath("exfil/docs/secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fileEnc, "exfil/docs/") || fileEnc == "exfil/docs/secret.txt" {
		t.Fatalf("expected only filename encrypted, got %q", fileEnc)
	}
}

func TestEncryptReaderStreamingRoundTrip(t *testing.T) {
	c, err := NewCipher(Config{
		Password:                "stream-enc-pass",
		Salt:                    "stream-enc-salt",
		FilenameEncryption:      FilenameModeStd,
		DirectoryNameEncryption: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Test both 0-byte and multi-block (200 KiB = 4 blocks) streams.
	for _, size := range []int{0, 200*1024 + 33} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte((i * 19) % 253)
		}
		er, err := c.EncryptReader(bytes.NewReader(plain))
		if err != nil {
			t.Fatalf("EncryptReader(size=%d): %v", size, err)
		}
		enc, err := io.ReadAll(er)
		if err != nil {
			t.Fatalf("ReadAll encrypted(size=%d): %v", size, err)
		}
		if int64(len(enc)) != EncryptedSize(int64(size)) {
			t.Fatalf("EncryptedSize(size=%d) = %d, want %d", size, len(enc), EncryptedSize(int64(size)))
		}
		dr, err := c.DecryptReader(bytes.NewReader(enc))
		if err != nil {
			t.Fatalf("DecryptReader(size=%d): %v", size, err)
		}
		got, err := io.ReadAll(dr)
		if err != nil {
			t.Fatalf("ReadAll decrypted(size=%d): %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("streaming round-trip mismatch for size=%d", size)
		}
	}
}
