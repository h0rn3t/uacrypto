package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
)

// CFB is DSTU 7624 cipher feedback ("гамування зі зворотним зв'язком за
// шифрограмою") with a segment of one bit or a whole number of bytes.
// Each segment is XORed with the last bits of its keystream block. The next
// keystream block encrypts that block with its last segment bits replaced by
// the ciphertext. A partial last segment uses the last bits of its keystream
// block. Bouncy Castle and the CFB of crypto/cipher take the leading bytes, so
// they agree only on whole blocks with a segment of one block.
type CFB struct {
	block   cipher.Block
	segment int // bytes, or zero for CFB-1
}

// NewCFB returns CFB with a segment of segment bytes over block, which is
// already keyed. The segment is 1, 8, 16, 32 or 64 bytes and must fit
// in one block. For a one-bit segment use [NewCFBBits].
//
// The IV given to Encrypt must be random and unpredictable for every message
// (8.1): take it from crypto/rand. CFB does not authenticate the message.
func NewCFB(block cipher.Block, segment int) (*CFB, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if segment > n || (segment != 1 && segment != 8 && segment != 16 && segment != 32 && segment != 64) {
		return nil, fmt.Errorf("kalyna: CFB segment %d, want 1, 8, 16, 32 or 64 bytes up to %d", segment, n)
	}
	return &CFB{block: block, segment: segment}, nil
}

// NewCFBBits accepts the segment sizes of section 8.1 in bits.
func NewCFBBits(block cipher.Block, q int) (*CFB, error) {
	if q == 1 {
		if _, err := blockBytes(block); err != nil {
			return nil, err
		}
		return &CFB{block: block}, nil
	}
	if q%8 != 0 {
		return nil, fmt.Errorf("kalyna: invalid CFB segment of %d bits", q)
	}
	return NewCFB(block, q/8)
}

// Encrypt encrypts plaintext of any length under iv, which is one block long.
func (c *CFB) Encrypt(iv, plaintext []byte) ([]byte, error) {
	return c.transform(iv, plaintext, 0, true)
}

// Decrypt decrypts ciphertext of any length under iv, which is one block long.
func (c *CFB) Decrypt(iv, ciphertext []byte) ([]byte, error) {
	return c.transform(iv, ciphertext, 0, false)
}

// EncryptBits encrypts bitLen bits packed most significant bit first.
// Unused low bits in the last byte are ignored and returned as zeros.
func (c *CFB) EncryptBits(iv, plaintext []byte, bitLen int) ([]byte, error) {
	if err := checkBits(plaintext, bitLen); err != nil {
		return nil, err
	}
	return c.transform(iv, plaintext, bitLen%8, true)
}

// DecryptBits reverses EncryptBits with the same bit length.
func (c *CFB) DecryptBits(iv, ciphertext []byte, bitLen int) ([]byte, error) {
	if err := checkBits(ciphertext, bitLen); err != nil {
		return nil, err
	}
	return c.transform(iv, ciphertext, bitLen%8, false)
}

func (c *CFB) transform(iv, src []byte, tail int, encrypt bool) ([]byte, error) {
	n := c.block.BlockSize()
	if len(iv) != n {
		return nil, fmt.Errorf("kalyna: CFB IV length %d, want %d", len(iv), n)
	}
	gamma := make([]byte, n)
	c.block.Encrypt(gamma, iv)
	dst := make([]byte, len(src))
	defer clear(gamma)
	if c.segment == 0 {
		c.feedbackBits(dst, src, gamma, tail, encrypt)
		return dst, nil
	}
	full := len(src)
	if tail != 0 {
		full--
	}
	off := n - c.segment
	i := 0
	for ; full-i >= c.segment; i += c.segment {
		out := dst[i : i+c.segment]
		subtle.XORBytes(out, src[i:i+c.segment], gamma[off:])
		ciphertext := out
		if !encrypt {
			ciphertext = src[i : i+c.segment]
		}
		copy(gamma[off:], ciphertext)
		c.block.Encrypt(gamma, gamma)
	}
	// The final segment uses the rightmost message-length bits of gamma.
	rest := gamma[n-(len(src)-i):]
	if tail == 0 {
		subtle.XORBytes(dst[i:], src[i:], rest)
	} else {
		for j := range rest {
			v := rest[j] << (8 - tail)
			if j+1 < len(rest) {
				v |= rest[j+1] >> tail
			}
			dst[i+j] = src[i+j] ^ v
		}
		dst[len(dst)-1] &= 0xff << (8 - tail)
	}
	return dst, nil
}

// CFB-1 replaces the last bit of gamma with the ciphertext bit (8.2).
func (c *CFB) feedbackBits(dst, src, gamma []byte, tail int, encrypt bool) {
	last := len(gamma) - 1
	for i, v := range src {
		bits := 8
		if i == len(src)-1 && tail != 0 {
			bits = tail
		}
		for j := range bits {
			in := (v >> (7 - j)) & 1
			out := in ^ (gamma[last] & 1)
			dst[i] |= out << (7 - j)
			if encrypt {
				in = out
			}
			gamma[last] = gamma[last]&0xfe | in
			c.block.Encrypt(gamma, gamma)
		}
	}
}
