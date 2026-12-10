package rclonecrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

const (
	FileMagic        = "RCLONE\x00\x00"
	FileMagicSize    = 8
	FileNonceSize    = 24
	FileHeaderSize   = FileMagicSize + FileNonceSize   // 32 bytes
	BlockHeaderSize  = secretbox.Overhead              // 16 bytes
	BlockDataSize    = 64 * 1024                       // 65536 bytes plaintext per block
	BlockSize        = BlockHeaderSize + BlockDataSize // 65552 bytes ciphertext per block
	FilenameModeOff  = "off"
	FilenameModeStd  = "standard"
	EncodingBase32   = "base32"
	EncodingBase64   = "base64"
	maxFilenameBytes = 2048
)

var (
	// defaultSalt is rclone crypt's built-in salt used when password2 is empty.
	defaultSalt = []byte{0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1}

	// rcloneObscureKey is rclone's public AES-256-CTR key used by `rclone obscure`.
	rcloneObscureKey = []byte{
		0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d,
		0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
		0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb,
		0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
	}

	base32HexNoPad = base32.HexEncoding.WithPadding(base32.NoPadding)
)

// RevealObscured decodes an rclone-obscured password (from rclone.conf).
func RevealObscured(obscured string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(obscured))
	if err != nil {
		return "", fmt.Errorf("rclonecrypt: invalid obscured password encoding: %w", err)
	}
	if len(raw) < aes.BlockSize {
		return "", errors.New("rclonecrypt: obscured password too short")
	}
	iv := raw[:aes.BlockSize]
	ciphertext := raw[aes.BlockSize:]
	block, err := aes.NewCipher(rcloneObscureKey)
	if err != nil {
		return "", err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCTR(block, iv).XORKeyStream(plain, ciphertext)
	return string(plain), nil
}

// Config describes an rclone crypt configuration.
type Config struct {
	Password                string
	Salt                    string // rclone password2 (optional)
	PasswordsObscured       bool   // true if Password/Salt were copied obscured from rclone.conf
	FilenameEncryption      string // "standard" (default) or "off"
	DirectoryNameEncryption bool   // encrypt/decrypt directory segments when FilenameEncryption == "standard"
	FilenameEncoding        string // "base32" (default) or "base64"
}

// Cipher implements rclone crypt filename and streaming file encryption/decryption.
type Cipher struct {
	dataKey                 [32]byte
	nameKey                 [32]byte
	nameTweak               [16]byte
	block                   cipher.Block
	filenameEncryption      string
	directoryNameEncryption bool
	filenameEncoding        string
}

// NewCipher derives the rclone crypt keys using scrypt(N=16384, r=8, p=1).
func NewCipher(cfg Config) (*Cipher, error) {
	pass := cfg.Password
	salt := cfg.Salt
	if cfg.PasswordsObscured {
		if pass != "" {
			p, err := RevealObscured(pass)
			if err != nil {
				return nil, fmt.Errorf("password: %w", err)
			}
			pass = p
		}
		if salt != "" {
			s, err := RevealObscured(salt)
			if err != nil {
				return nil, fmt.Errorf("salt: %w", err)
			}
			salt = s
		}
	}
	if pass == "" {
		return nil, errors.New("rclonecrypt: password is required")
	}

	saltBytes := defaultSalt
	if salt != "" {
		saltBytes = []byte(salt)
	}

	key, err := scrypt.Key([]byte(pass), saltBytes, 16384, 8, 1, 32+32+16)
	if err != nil {
		return nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.FilenameEncryption))
	if mode == "" {
		mode = FilenameModeStd
	}
	if mode != FilenameModeStd && mode != FilenameModeOff {
		return nil, fmt.Errorf("rclonecrypt: unsupported filename encryption mode %q", cfg.FilenameEncryption)
	}

	enc := strings.ToLower(strings.TrimSpace(cfg.FilenameEncoding))
	if enc == "" {
		enc = EncodingBase32
	}
	if enc != EncodingBase32 && enc != EncodingBase64 {
		return nil, fmt.Errorf("rclonecrypt: unsupported filename encoding %q", cfg.FilenameEncoding)
	}

	c := &Cipher{
		filenameEncryption:      mode,
		directoryNameEncryption: cfg.DirectoryNameEncryption,
		filenameEncoding:        enc,
	}
	copy(c.dataKey[:], key[0:32])
	copy(c.nameKey[:], key[32:64])
	copy(c.nameTweak[:], key[64:80])

	bc, err := aes.NewCipher(c.nameKey[:])
	if err != nil {
		return nil, err
	}
	c.block = bc
	return c, nil
}

func pkcs7Pad(data []byte) []byte {
	pad := aes.BlockSize - (len(data) % aes.BlockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errors.New("rclonecrypt: invalid padded block length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		return nil, errors.New("rclonecrypt: invalid PKCS#7 padding")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, errors.New("rclonecrypt: corrupted PKCS#7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

// EncryptSegment encrypts a single path segment using rclone standard EME mode.
func (c *Cipher) EncryptSegment(plain string) (string, error) {
	if plain == "" || c.filenameEncryption == FilenameModeOff {
		return plain, nil
	}
	padded := pkcs7Pad([]byte(plain))
	if len(padded) > maxFilenameBytes {
		return "", errors.New("rclonecrypt: filename too long")
	}
	enc, err := emeTransform(c.block, c.nameTweak[:], padded, emeEncrypt)
	if err != nil {
		return "", err
	}
	if c.filenameEncoding == EncodingBase64 {
		return base64.RawURLEncoding.EncodeToString(enc), nil
	}
	return strings.ToLower(base32HexNoPad.EncodeToString(enc)), nil
}

// DecryptSegment decrypts a single path segment using rclone standard EME mode.
func (c *Cipher) DecryptSegment(encoded string) (string, error) {
	if encoded == "" || c.filenameEncryption == FilenameModeOff {
		return encoded, nil
	}
	var raw []byte
	var err error
	if c.filenameEncoding == EncodingBase64 {
		raw, err = base64.RawURLEncoding.DecodeString(encoded)
	} else {
		raw, err = base32HexNoPad.DecodeString(strings.ToUpper(encoded))
	}
	if err != nil {
		return "", fmt.Errorf("rclonecrypt: decode segment: %w", err)
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 || len(raw) > maxFilenameBytes {
		return "", errors.New("rclonecrypt: invalid encrypted segment length")
	}
	dec, err := emeTransform(c.block, c.nameTweak[:], raw, emeDecrypt)
	if err != nil {
		return "", err
	}
	unpadded, err := pkcs7Unpad(dec)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(unpadded) {
		return "", errors.New("rclonecrypt: decrypted segment is not valid UTF-8")
	}
	return string(unpadded), nil
}

// EncryptDirPath encrypts all directory segments of a slash-separated path
// (respecting DirectoryNameEncryption).
func (c *Cipher) EncryptDirPath(rel string) (string, error) {
	rel = strings.Trim(rel, "/")
	if rel == "" || c.filenameEncryption == FilenameModeOff || !c.directoryNameEncryption {
		return rel, nil
	}
	segs := strings.Split(rel, "/")
	out := make([]string, len(segs))
	for i, s := range segs {
		enc, err := c.EncryptSegment(s)
		if err != nil {
			return "", err
		}
		out[i] = enc
	}
	return strings.Join(out, "/"), nil
}

// EncryptFilePath encrypts a slash-separated file path (directories encrypted
// when DirectoryNameEncryption is true; filename encrypted when FilenameModeStd).
func (c *Cipher) EncryptFilePath(rel string) (string, error) {
	rel = strings.Trim(rel, "/")
	if rel == "" || c.filenameEncryption == FilenameModeOff {
		return rel, nil
	}
	segs := strings.Split(rel, "/")
	out := make([]string, len(segs))
	for i, s := range segs {
		isLast := i == len(segs)-1
		if isLast || c.directoryNameEncryption {
			enc, err := c.EncryptSegment(s)
			if err != nil {
				return "", err
			}
			out[i] = enc
		} else {
			out[i] = s
		}
	}
	return strings.Join(out, "/"), nil
}

// DecryptDirSegment decrypts a single directory name when DirectoryNameEncryption is enabled.
func (c *Cipher) DecryptDirSegment(seg string) (string, error) {
	if c.filenameEncryption == FilenameModeOff || !c.directoryNameEncryption {
		return seg, nil
	}
	return c.DecryptSegment(seg)
}

// DecryptFileSegment decrypts a single file name when FilenameEncryption is enabled.
func (c *Cipher) DecryptFileSegment(seg string) (string, error) {
	if c.filenameEncryption == FilenameModeOff {
		return seg, nil
	}
	return c.DecryptSegment(seg)
}

// DecryptedSize computes the exact plaintext byte length of an rclone-encrypted
// object from its encrypted byte size without reading its contents.
func DecryptedSize(encryptedSize int64) (int64, error) {
	if encryptedSize < FileHeaderSize {
		return 0, errors.New("rclonecrypt: encrypted file smaller than header")
	}
	dataSize := encryptedSize - FileHeaderSize
	blocks := dataSize / BlockSize
	residue := dataSize % BlockSize
	plain := blocks * BlockDataSize
	if residue > 0 {
		if residue < BlockHeaderSize {
			return 0, errors.New("rclonecrypt: truncated final block")
		}
		plain += residue - BlockHeaderSize
	}
	return plain, nil
}

// EncryptedSize computes the exact ciphertext byte length for a plaintext size.
func EncryptedSize(plainSize int64) int64 {
	if plainSize <= 0 {
		return FileHeaderSize
	}
	blocks := plainSize / BlockDataSize
	residue := plainSize % BlockDataSize
	enc := int64(FileHeaderSize) + blocks*BlockSize
	if residue > 0 {
		enc += BlockHeaderSize + residue
	}
	return enc
}

// addNonce adds delta to a 24-byte little-endian unsigned integer nonce.
func addNonce(nonce *[FileNonceSize]byte, delta uint64) {
	var carry uint64 = delta
	for i := 0; i < FileNonceSize && carry > 0; i++ {
		sum := uint64(nonce[i]) + (carry & 0xff)
		nonce[i] = byte(sum & 0xff)
		carry = (carry >> 8) + (sum >> 8)
	}
}

// ParseHeader validates the 32-byte rclone crypt file header and returns the initial nonce.
func ParseHeader(hdr []byte) ([FileNonceSize]byte, error) {
	var nonce [FileNonceSize]byte
	if len(hdr) != FileHeaderSize {
		return nonce, errors.New("rclonecrypt: invalid header length")
	}
	if !bytes.Equal(hdr[:FileMagicSize], []byte(FileMagic)) {
		return nonce, errors.New("rclonecrypt: invalid RCLONE file magic")
	}
	copy(nonce[:], hdr[FileMagicSize:FileHeaderSize])
	return nonce, nil
}

// DecryptReader wraps an rclone-encrypted stream and yields decrypted plaintext
// with O(64 KiB) memory usage.
func (c *Cipher) DecryptReader(r io.Reader) (io.Reader, error) {
	var hdr [FileHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("rclonecrypt: read header: %w", err)
	}
	nonce, err := ParseHeader(hdr[:])
	if err != nil {
		return nil, err
	}
	return &decryptReader{
		c:     c,
		r:     r,
		nonce: nonce,
		raw:   make([]byte, BlockSize),
	}, nil
}

// DecryptRangeReader decrypts a stream that begins at encrypted block `startBlock`
// (byte offset FileHeaderSize + startBlock*BlockSize), skips `skipBytes` inside
// the first decrypted block, and yields at most `limit` plaintext bytes.
func (c *Cipher) DecryptRangeReader(initialNonce [FileNonceSize]byte, startBlock uint64, skipBytes int, limit int64, r io.Reader) io.Reader {
	nonce := initialNonce
	addNonce(&nonce, startBlock)
	dr := &decryptReader{
		c:     c,
		r:     r,
		nonce: nonce,
		raw:   make([]byte, BlockSize),
		skip:  skipBytes,
	}
	if limit >= 0 {
		return io.LimitReader(dr, limit)
	}
	return dr
}

type decryptReader struct {
	c     *Cipher
	r     io.Reader
	nonce [FileNonceSize]byte
	raw   []byte
	buf   []byte
	skip  int
	eof   bool
}

func (d *decryptReader) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.eof {
			return 0, io.EOF
		}
		n, err := io.ReadFull(d.r, d.raw)
		if err == io.EOF {
			d.eof = true
			return 0, io.EOF
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return 0, err
		}
		if err == io.ErrUnexpectedEOF {
			d.eof = true
		}
		if n < BlockHeaderSize {
			return 0, errors.New("rclonecrypt: truncated encrypted block")
		}
		plain, ok := secretbox.Open(nil, d.raw[:n], &d.nonce, &d.c.dataKey)
		if !ok {
			return 0, errors.New("rclonecrypt: block authentication failed (wrong password/salt or corrupted data)")
		}
		addNonce(&d.nonce, 1)
		if d.skip > 0 {
			if d.skip >= len(plain) {
				d.skip -= len(plain)
				continue
			}
			plain = plain[d.skip:]
			d.skip = 0
		}
		d.buf = plain
	}
	copied := copy(p, d.buf)
	d.buf = d.buf[copied:]
	return copied, nil
}

// EncryptReader wraps a plaintext stream and yields rclone-encrypted bytes
// (32-byte header + 64 KiB NaCl secretbox blocks) with O(64 KiB) memory usage,
// suitable for multi-GB streaming S3 multipart uploads.
func (c *Cipher) EncryptReader(r io.Reader) (io.Reader, error) {
	var nonce [FileNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	hdr := make([]byte, 0, FileHeaderSize)
	hdr = append(hdr, FileMagic...)
	hdr = append(hdr, nonce[:]...)
	return &encryptReader{
		c:     c,
		r:     r,
		nonce: nonce,
		plain: make([]byte, BlockDataSize),
		buf:   hdr,
	}, nil
}

type encryptReader struct {
	c     *Cipher
	r     io.Reader
	nonce [FileNonceSize]byte
	plain []byte
	buf   []byte
	eof   bool
}

func (e *encryptReader) Read(p []byte) (int, error) {
	for len(e.buf) == 0 {
		if e.eof {
			return 0, io.EOF
		}
		n, err := io.ReadFull(e.r, e.plain)
		if err == io.EOF {
			e.eof = true
			return 0, io.EOF
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return 0, err
		}
		if err == io.ErrUnexpectedEOF {
			e.eof = true
		}
		if n == 0 {
			e.eof = true
			return 0, io.EOF
		}
		e.buf = secretbox.Seal(nil, e.plain[:n], &e.nonce, &e.c.dataKey)
		addNonce(&e.nonce, 1)
	}
	copied := copy(p, e.buf)
	e.buf = e.buf[copied:]
	return copied, nil
}

// EncryptBytes encrypts plaintext into the rclone crypt binary format.
func (c *Cipher) EncryptBytes(plain []byte) ([]byte, error) {
	var nonce [FileNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 0, EncryptedSize(int64(len(plain))))
	out = append(out, FileMagic...)
	out = append(out, nonce[:]...)
	for off := 0; off < len(plain); off += BlockDataSize {
		end := min(off+BlockDataSize, len(plain))
		out = secretbox.Seal(out, plain[off:end], &nonce, &c.dataKey)
		addNonce(&nonce, 1)
	}
	return out, nil
}
