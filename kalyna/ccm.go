package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
)

// CCM is DSTU 7624 CCM over a 16-, 32- or 64-byte block cipher.
// The nonce must be exactly one block, and its first block size - Nb - 1
// bytes, the part that enters the tag, must not repeat under one key (13.1).
// Nb is 1 to 16, leaving at least one nonce byte. The tag is 8, 16, 32,
// 48 or 64 bytes and at most one block.
type CCM struct {
	block   cipher.Block
	nb      int
	tagSize int
}

// NewCCM returns CCM with the length parameter Nb and a tag of tagSize bytes.
// block is already keyed.
func NewCCM(block cipher.Block, nb, tagSize int) (*CCM, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if nb < 1 || nb > min(16, n-2) {
		return nil, fmt.Errorf("kalyna: CCM Nb %d, want 1..%d", nb, min(16, n-2))
	}
	switch tagSize {
	case 8, 16, 32, 48, 64:
	default:
		return nil, fmt.Errorf("kalyna: CCM tag size %d, want 8, 16, 32, 48 or 64 bytes and at most the %d-byte block", tagSize, n)
	}
	if tagSize > n {
		return nil, fmt.Errorf("kalyna: CCM tag size %d, want 8, 16, 32, 48 or 64 bytes and at most the %d-byte block", tagSize, n)
	}
	return &CCM{block: block, nb: nb, tagSize: tagSize}, nil
}

// Both byte counts must fit in the Nb-byte fields of G1 and G2.
func (c *CCM) checkLength(size int) error {
	if size < 0 || size>>(8*c.nb) != 0 {
		return fmt.Errorf("kalyna: CCM length %d exceeds the %d-byte field", size, c.nb)
	}
	return nil
}

// putLength writes a checked byte count in little-endian order.
func putLength(dst []byte, size int) {
	for i := range dst {
		dst[i] = byte(size & 255)
		size >>= 8
	}
}

// Seal encrypts nonempty plaintext and appends the tag. additionalData is
// authenticated and is not encrypted.
func (c *CCM) Seal(nonce, plaintext, additionalData []byte) ([]byte, error) {
	n := c.block.BlockSize()
	if err := nonceLen(len(nonce), n); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 || len(plaintext) > math.MaxInt-c.tagSize {
		return nil, errors.New("kalyna: invalid CCM plaintext length")
	}
	if err := c.checkLength(len(plaintext)); err != nil {
		return nil, err
	}
	if err := c.checkLength(len(additionalData)); err != nil {
		return nil, err
	}
	nonceBlock := leftAlign(nonce, n)
	mac := c.sum(nonceBlock, additionalData, plaintext)
	// The tag is encrypted with the keystream that follows the plaintext,
	// not from a fresh block.
	gamma := c.keystream(nonceBlock)
	out := make([]byte, len(plaintext)+c.tagSize)
	gamma.XORKeyStream(out, plaintext)
	gamma.XORKeyStream(out[len(plaintext):], mac[:c.tagSize])
	gamma.wipe()
	clear(mac)
	return out, nil
}

// Open checks the tag of ciphertext and returns the plaintext.
// A mismatch returns ErrAuthentication and a nil plaintext. The recovered
// plaintext is discarded when the tag does not match.
func (c *CCM) Open(nonce, ciphertext, additionalData []byte) ([]byte, error) {
	n := c.block.BlockSize()
	if err := nonceLen(len(nonce), n); err != nil {
		return nil, err
	}
	if len(ciphertext) <= c.tagSize {
		return nil, ErrAuthentication
	}
	bodyLen := len(ciphertext) - c.tagSize
	if err := c.checkLength(bodyLen); err != nil {
		return nil, err
	}
	if err := c.checkLength(len(additionalData)); err != nil {
		return nil, err
	}
	nonceBlock := leftAlign(nonce, n)
	gamma := c.keystream(nonceBlock)
	plain := make([]byte, bodyLen)
	gamma.XORKeyStream(plain, ciphertext[:bodyLen])
	got := make([]byte, c.tagSize)
	gamma.XORKeyStream(got, ciphertext[bodyLen:])
	gamma.wipe()
	want := c.sum(nonceBlock, additionalData, plain)
	match := subtle.ConstantTimeCompare(want[:c.tagSize], got)
	clear(want)
	clear(got)
	if match != 1 {
		clear(plain)
		return nil, ErrAuthentication
	}
	return plain, nil
}

// keystream is the counter keystream from E(nonce block). It runs over the
// plaintext and then over the tag.
func (c *CCM) keystream(nonceBlock []byte) *ctr {
	counter := make([]byte, len(nonceBlock))
	c.block.Encrypt(counter, nonceBlock)
	return newCounter(c.block, counter)
}

// sum is the tag of 13.2. With associated data O it is the CBC-MAC over
// G1 || G2 || O, G2 being the length of O followed by the zeros that end O on
// a block boundary; without it the chain starts from G1 itself, not E(G1).
// The plaintext follows, a partial last block padded with 80 00... (Б.2).
func (c *CCM) sum(nonceBlock, additionalData, plaintext []byte) []byte {
	n := c.block.BlockSize()
	mac := make([]byte, n)
	off := n - c.nb - 1
	copy(mac[:off], nonceBlock[:off])
	putLength(mac[off:n-1], len(plaintext))
	mac[n-1] = ccmFlag(len(additionalData) > 0, c.tagSize, c.nb)
	if len(additionalData) > 0 {
		c.block.Encrypt(mac, mac)
		tail := len(additionalData) % n
		zeros := (2*n - tail - c.nb) % n
		head := make([]byte, c.nb+zeros+tail)
		putLength(head[:c.nb], len(additionalData))
		copy(head[c.nb+zeros:], additionalData[:tail])
		cbcMAC(c.block, mac, head)
		cbcMAC(c.block, mac, additionalData[tail:])
		clear(head)
	}
	cbcMAC(c.block, mac, plaintext)
	return mac
}

func ccmFlag(associatedData bool, tagSize, nb int) byte {
	var code byte
	switch tagSize {
	case 8:
		code = 2
	case 16:
		code = 3
	case 32:
		code = 4
	case 48:
		code = 5
	default:
		code = 6
	}
	flag := (code << 4) | byte(nb-1) //nolint:gosec // G115: NewCCM validates Nb in 1..16.
	if associatedData {
		flag |= 0x80
	}
	return flag
}

// cbcMAC chains data into mac. A partial last block is padded with 80 00...
// (Б.2).
func cbcMAC(block cipher.Block, mac, data []byte) {
	n := len(mac)
	for off := 0; off < len(data); off += n {
		end := min(off+n, len(data))
		subtle.XORBytes(mac[:end-off], mac[:end-off], data[off:end])
		if end-off < n {
			mac[end-off] ^= 0x80
		}
		block.Encrypt(mac, mac)
	}
}

func leftAlign(nonce []byte, n int) []byte {
	block := make([]byte, n)
	copy(block, nonce)
	return block
}
