package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// GCM is DSTU 7624 GCM over a 16-, 32- or 64-byte block cipher. The nonce
// must be exactly one block. A partial final block of the additional data or
// the ciphertext is padded with 80 00... inside GHASH (12.2, Б.2).
type GCM struct {
	block     cipher.Block
	h         []uint64
	reduction uint64
	tagSize   int  // bytes
	tagMask   byte // of the last tag byte: clears the unused bits of a tag in bits
	bindNonce bool
	strict    bool // NewGCMStrict: no message with both parts empty
}

// NewGCM returns GCM as DSTU 7624 defines it and as its examples and the
// certified UAPKI library compute it, with a tag of tagSize bytes, 8 through
// the block size. block is already keyed.
//
// The standard leaves the nonce out of the tag: a tag still verifies under a
// different nonce, which only garbles the plaintext, and a message with no
// plaintext has the same tag under every nonce. Systems that talk only to
// themselves can use [NewGCMWithNonceAuth] instead.
func NewGCM(block cipher.Block, tagSize int) (*GCM, error) {
	return newGCMBytes(block, tagSize, false)
}

// NewGCMWithNonceAuth returns GCM that also authenticates the nonce, as the
// first block of the additional data: its output is that of [NewGCM] given
// nonce || additionalData. It does not interoperate with DSTU 7624 GCM.
func NewGCMWithNonceAuth(block cipher.Block, tagSize int) (*GCM, error) {
	return newGCMBytes(block, tagSize, true)
}

func newGCMBytes(block cipher.Block, tagSize int, bindNonce bool) (*GCM, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if tagSize < 8 || tagSize > n {
		return nil, fmt.Errorf("kalyna: GCM tag size %d, want 8..%d", tagSize, n)
	}
	return newGCM(block, 8*tagSize, bindNonce, false)
}

func newGCM(block cipher.Block, tagBits int, bindNonce, strict bool) (*GCM, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if tagBits < 64 || tagBits > 8*n {
		return nil, fmt.Errorf("kalyna: GCM tag of %d bits, want 64..%d", tagBits, 8*n)
	}
	zero := make([]byte, n)
	block.Encrypt(zero, zero)
	h := wordsLE(zero)
	clear(zero)
	return &GCM{
		block:     block,
		h:         h,
		reduction: reductionPolynomial(n),
		tagSize:   (tagBits + 7) / 8,
		tagMask:   byte(0xff << ((8 - tagBits%8) % 8)),
		bindNonce: bindNonce,
		strict:    strict,
	}, nil
}

// checkParts rejects, for NewGCMStrict, a message whose open and
// confidential parts are both empty (12.1).
func (g *GCM) checkParts(msgLen, aadLen int) error {
	if g.strict && msgLen == 0 && aadLen == 0 {
		return errors.New("kalyna: GCM of an empty message, 12.1 wants one bit at least")
	}
	return nil
}

// mac is the GMAC of data, tail as in absorb.
func (g *GCM) mac(data []byte, tail int) ([]byte, error) {
	if err := fitsBitLength(len(data)); err != nil {
		return nil, err
	}
	tag := g.tag(nil, data, nil, tail, 0)[:g.tagSize]
	tag[g.tagSize-1] &= g.tagMask
	return tag, nil
}

// Seal encrypts plaintext and appends the tag. additionalData is
// authenticated and is not encrypted.
func (g *GCM) Seal(nonce, plaintext, additionalData []byte) ([]byte, error) {
	return g.seal(nonce, plaintext, additionalData, 0, 0)
}

// SealBits encrypts msgBits plaintext bits and authenticates aadBits of
// additionalData, MSB first. The tag follows the last ciphertext byte,
// whose unused low bits are zero.
func (g *GCM) SealBits(nonce, plaintext, additionalData []byte, msgBits, aadBits int) ([]byte, error) {
	if err := checkGCMSize(plaintext, additionalData, msgBits, aadBits); err != nil {
		return nil, err
	}
	return g.seal(nonce, plaintext, additionalData, msgBits%8, aadBits%8)
}

func checkGCMSize(msg, aad []byte, msgBits, aadBits int) error {
	if msgBits != 0 || len(msg) != 0 {
		if err := checkBits(msg, msgBits); err != nil {
			return err
		}
	}
	if aadBits != 0 || len(aad) != 0 {
		return checkBits(aad, aadBits)
	}
	return nil
}

func (g *GCM) seal(nonce, plaintext, additionalData []byte, tail, aadTail int) ([]byte, error) {
	n := g.block.BlockSize()
	if err := nonceLen(len(nonce), n); err != nil {
		return nil, err
	}
	if err := g.checkParts(len(plaintext), len(additionalData)); err != nil {
		return nil, err
	}
	if err := fitsBitLength(len(plaintext)); err != nil {
		return nil, err
	}
	if err := fitsBitLength(len(additionalData)); err != nil {
		return nil, err
	}
	gamma := g.keystream(nonce)
	body := make([]byte, len(plaintext))
	gamma.XORKeyStream(body, plaintext)
	gamma.wipe()
	if tail != 0 {
		body[len(body)-1] &= 0xff << (8 - tail)
	}
	tag := g.tag(nonce, additionalData, body, aadTail, tail)
	out := make([]byte, len(body)+g.tagSize)
	copy(out, body)
	copy(out[len(body):], tag[:g.tagSize])
	out[len(out)-1] &= g.tagMask
	clear(tag)
	return out, nil
}

// Open checks the tag of ciphertext and returns the plaintext.
// A mismatch returns ErrAuthentication and a nil plaintext; the plaintext is
// not produced until the tag matches.
func (g *GCM) Open(nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return g.open(nonce, ciphertext, additionalData, 0, 0)
}

// OpenBits verifies the output of SealBits. msgBits excludes the tag.
func (g *GCM) OpenBits(nonce, ciphertext, additionalData []byte, msgBits, aadBits int) ([]byte, error) {
	if len(ciphertext) < g.tagSize {
		return nil, ErrAuthentication
	}
	body := ciphertext[:len(ciphertext)-g.tagSize]
	if err := checkGCMSize(body, additionalData, msgBits, aadBits); err != nil {
		return nil, err
	}
	if r := msgBits % 8; r != 0 && body[len(body)-1]<<r != 0 {
		return nil, ErrAuthentication
	}
	return g.open(nonce, ciphertext, additionalData, msgBits%8, aadBits%8)
}

func (g *GCM) open(nonce, ciphertext, additionalData []byte, tail, aadTail int) ([]byte, error) {
	n := g.block.BlockSize()
	if err := nonceLen(len(nonce), n); err != nil {
		return nil, err
	}
	if len(ciphertext) < g.tagSize {
		return nil, ErrAuthentication
	}
	bodyLen := len(ciphertext) - g.tagSize
	if err := g.checkParts(bodyLen, len(additionalData)); err != nil {
		return nil, err
	}
	if err := fitsBitLength(bodyLen); err != nil {
		return nil, err
	}
	if err := fitsBitLength(len(additionalData)); err != nil {
		return nil, err
	}
	body := ciphertext[:bodyLen]
	want := g.tag(nonce, additionalData, body, aadTail, tail)
	want[g.tagSize-1] &= g.tagMask
	match := subtle.ConstantTimeCompare(want[:g.tagSize], ciphertext[bodyLen:])
	clear(want)
	if match != 1 {
		return nil, ErrAuthentication
	}
	gamma := g.keystream(nonce)
	plain := make([]byte, bodyLen)
	gamma.XORKeyStream(plain, body)
	gamma.wipe()
	if tail != 0 {
		plain[len(plain)-1] &= 0xff << (8 - tail)
	}
	return plain, nil
}

// keystream is the counter keystream from E(nonce).
func (g *GCM) keystream(nonce []byte) *ctr {
	counter := make([]byte, len(nonce))
	g.block.Encrypt(counter, nonce)
	return newCounter(g.block, counter)
}

// tag is E(GHASH(additionalData, ciphertext) ⊕ lengths): the bit length of
// the additional data in the low word, of the ciphertext in the middle one.
// With bindNonce the nonce is the first block of the additional data.
func (g *GCM) tag(nonce, additionalData, ciphertext []byte, aadTail, tail int) []byte {
	acc := make([]uint64, g.block.BlockSize()/8)
	aadLen := uint64(len(additionalData))
	// On Apple M-series cores GHASH over all-zero data runs measurably
	// faster than over random data (internal/ctcheck); the flag removes it.
	subtle.WithDataIndependentTiming(func() {
		if g.bindNonce {
			g.absorb(acc, nonce, 0)
			aadLen += uint64(len(nonce))
		}
		g.absorb(acc, additionalData, aadTail)
		g.absorb(acc, ciphertext, tail)
	})
	acc[0] ^= aadLen<<3 - uint64((-aadTail)&7)
	acc[len(acc)/2] ^= uint64(len(ciphertext))<<3 - uint64((-tail)&7)
	buf := make([]byte, g.block.BlockSize())
	putWordsLE(buf, acc)
	clear(acc)
	g.block.Encrypt(buf, buf)
	return buf
}

func (g *GCM) absorb(acc []uint64, data []byte, tail int) {
	n := g.block.BlockSize()
	block := make([]byte, n)
	for off := 0; off < len(data); off += n {
		end := min(off+n, len(data))
		clear(block)
		copy(block, data[off:end])
		if end == len(data) && tail != 0 {
			block[end-off-1] &= 0xff << (8 - tail)
			block[end-off-1] |= 0x80 >> tail
		} else if end-off < n {
			block[end-off] = 0x80
		}
		for i := range acc {
			acc[i] ^= binary.LittleEndian.Uint64(block[i*8:])
		}
		copy(acc, multiply(acc, g.h, g.reduction))
	}
	clear(block)
}
