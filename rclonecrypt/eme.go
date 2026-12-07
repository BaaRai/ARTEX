package rclonecrypt

import (
	"crypto/cipher"
	"errors"
)

// EME (ECB-Mix-ECB) wide-block encryption mode (Halevi & Rogaway, 2003),
// matching the exact algorithm used by rclone crypt (via github.com/rfjakob/eme).

const emeBlockSize = 16

type emeDirection bool

const (
	emeEncrypt emeDirection = true
	emeDecrypt emeDirection = false
)

// multByTwo multiplies a 16-byte element in GF(2^128) by x modulo
// x^128 + x^7 + x^2 + x + 1 (0x87), little-endian byte order.
func multByTwo(out, in []byte) {
	var carry byte
	for j := 0; j < emeBlockSize; j++ {
		next := in[j] >> 7
		out[j] = (in[j] << 1) | carry
		carry = next
	}
	if carry != 0 {
		out[0] ^= 0x87
	}
}

func xorBlocks(out, a, b []byte) {
	for i := 0; i < emeBlockSize; i++ {
		out[i] = a[i] ^ b[i]
	}
}

func aesTransform(bc cipher.Block, dst, src []byte, dir emeDirection) {
	if dir == emeEncrypt {
		bc.Encrypt(dst, src)
	} else {
		bc.Decrypt(dst, src)
	}
}

// emeTransform encrypts or decrypts inputData (a non-empty multiple of 16 bytes,
// at most 128 blocks = 2048 bytes) using AES block cipher bc and a 16-byte tweak.
func emeTransform(bc cipher.Block, tweak, inputData []byte, dir emeDirection) ([]byte, error) {
	if len(tweak) != emeBlockSize {
		return nil, errors.New("rclonecrypt: tweak must be 16 bytes")
	}
	if len(inputData) == 0 || len(inputData)%emeBlockSize != 0 {
		return nil, errors.New("rclonecrypt: input length must be a positive multiple of 16")
	}
	m := len(inputData) / emeBlockSize
	if m > 128 {
		return nil, errors.New("rclonecrypt: input exceeds 128 AES blocks")
	}

	// Precompute L_0 = 2 * E(0^16), L_j = 2 * L_{j-1}.
	zero := make([]byte, emeBlockSize)
	li := make([]byte, emeBlockSize)
	bc.Encrypt(li, zero)
	lTable := make([][]byte, m)
	for j := 0; j < m; j++ {
		next := make([]byte, emeBlockSize)
		multByTwo(next, li)
		lTable[j] = next
		li = next
	}

	c := make([]byte, len(inputData))
	tmp := make([]byte, emeBlockSize)

	// Pass 1: PPP_j = T(P_j ^ L_j)
	for j := 0; j < m; j++ {
		pj := inputData[j*emeBlockSize : (j+1)*emeBlockSize]
		xorBlocks(tmp, pj, lTable[j])
		aesTransform(bc, c[j*emeBlockSize:(j+1)*emeBlockSize], tmp, dir)
	}

	// MP = PPP_0 ^ PPP_1 ^ ... ^ PPP_{m-1} ^ tweak
	mp := make([]byte, emeBlockSize)
	xorBlocks(mp, c[0:emeBlockSize], tweak)
	for j := 1; j < m; j++ {
		xorBlocks(mp, mp, c[j*emeBlockSize:(j+1)*emeBlockSize])
	}

	// MC = T(MP), M = MP ^ MC
	mc := make([]byte, emeBlockSize)
	aesTransform(bc, mc, mp, dir)
	mVal := make([]byte, emeBlockSize)
	xorBlocks(mVal, mp, mc)

	// Pass 2: CCC_j = PPP_j ^ (2^j * M) for j = 1..m-1
	for j := 1; j < m; j++ {
		multByTwo(mVal, mVal)
		xorBlocks(c[j*emeBlockSize:(j+1)*emeBlockSize], c[j*emeBlockSize:(j+1)*emeBlockSize], mVal)
	}

	// CCC_0 = MC ^ CCC_1 ^ ... ^ CCC_{m-1} ^ tweak
	ccc0 := make([]byte, emeBlockSize)
	xorBlocks(ccc0, mc, tweak)
	for j := 1; j < m; j++ {
		xorBlocks(ccc0, ccc0, c[j*emeBlockSize:(j+1)*emeBlockSize])
	}
	copy(c[0:emeBlockSize], ccc0)

	// Pass 3: C_j = T(CCC_j) ^ L_j
	for j := 0; j < m; j++ {
		cj := c[j*emeBlockSize : (j+1)*emeBlockSize]
		aesTransform(bc, tmp, cj, dir)
		xorBlocks(cj, tmp, lTable[j])
	}

	return c, nil
}
