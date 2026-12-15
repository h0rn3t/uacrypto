package gost28147

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// The functions of this file follow DSTU 9311:2024 strictly, where NewMAC
// follows cryptonite and UAPKI.
//
// Bit order. A message of n bits is held in (n+7)/8 bytes: bit i of the
// message, counting from 0, is bit i%8 (from the least significant) of
// byte i/8. Bit 1 of the standard is thus the least significant bit of the
// first byte, as in the byte API, and a message of 8k bits is just its k
// bytes. The unused high bits of a partial last byte are ignored on input
// and zero on output; the bit length travels apart from the bytes, in the
// caller's own protocol.

// ErrMACMismatch is returned when a MAC does not match the data it covers.
var ErrMACMismatch = errors.New("gost28147: MAC mismatch")

// MACBits returns the MAC of DSTU 9311:2024, 8.3: the high macBits bits of N1
// after the message of msgBits bits went through 16 rounds block by block,
// its partial last block padded with zero bits. macBits is 1 through 32 and
// the result is (macBits+7)/8 bytes in the bit order above, so the 32-bit MAC
// is N1 little-endian, the 4 bytes NewMAC(key, sbox, 4) gives. msg is
// (msgBits+7)/8 bytes. As scheme Б.10 requires, the message is longer than
// one block, 65 bits at least; NewMAC also MACs shorter ones.
func MACBits(key []byte, sbox Sbox, msg []byte, msgBits, macBits int) ([]byte, error) {
	if msgBits <= 8*BlockSize {
		return nil, fmt.Errorf("gost28147: MAC of a %d-bit message, DSTU 9311:2024 needs more than %d", msgBits, 8*BlockSize)
	}
	if len(msg) != (msgBits+7)/8 {
		return nil, fmt.Errorf("gost28147: %d-bit message in %d bytes, want %d", msgBits, len(msg), (msgBits+7)/8)
	}
	if macBits < 1 || macBits > 32 {
		return nil, fmt.Errorf("gost28147: MAC of %d bits, want 1..32", macBits)
	}
	h, err := NewMAC(key, sbox, 4)
	if err != nil {
		return nil, err
	}
	defer Destroy(h)
	last := len(msg) - 1
	h.Write(msg[:last])
	h.Write([]byte{msg[last] & tailMask(msgBits)})
	n1 := binary.LittleEndian.Uint32(h.Sum(nil)) >> (32 - macBits)
	return binary.LittleEndian.AppendUint32(nil, n1)[:(macBits+7)/8], nil
}

// MAC9311 is MACBits of a whole-byte message: the macBits-bit MAC of msg,
// which is longer than 8 bytes.
func MAC9311(key []byte, sbox Sbox, msg []byte, macBits int) ([]byte, error) {
	return MACBits(key, sbox, msg, 8*len(msg), macBits)
}

// VerifyMAC9311 checks mac, the macBits-bit MAC of the msgBits-bit msg, as
// DSTU 9311:2024, 8.4 does: it computes the MAC with MACBits and compares it
// in constant time. It returns ErrMACMismatch when they differ, a MAC whose
// unused bits are not zero included, and the error of MACBits when the
// lengths are out of range.
func VerifyMAC9311(key []byte, sbox Sbox, msg []byte, msgBits int, mac []byte, macBits int) error {
	want, err := MACBits(key, sbox, msg, msgBits, macBits)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want, mac) != 1 {
		return ErrMACMismatch
	}
	return nil
}

// XORKeyStreamBits XORs the nbits bits of src with the key stream of s, a
// gamma ([NewCTR]) or cipher feedback stream, into dst, in the bit order
// above. src is (nbits+7)/8 bytes and dst at least as long. A partial last
// byte takes the low bits of one key stream byte, as DSTU 9311:2024 (6.1.5,
// 7.1.4) adds bit t_k of a partial last block to bit γ_k of its gamma and
// discards the rest; its unused bits in dst are set to zero. A partial byte ends the message:
// the standard has no data after a partial block, and s would continue with
// the next key stream byte. Like XORKeyStream, it panics on wrong lengths.
func XORKeyStreamBits(s cipher.Stream, dst, src []byte, nbits int) {
	n := (nbits + 7) / 8
	if nbits < 0 || len(src) != n || len(dst) < n {
		panic(fmt.Sprintf("gost28147: %d bits in %d bytes into %d", nbits, len(src), len(dst)))
	}
	full := nbits / 8
	s.XORKeyStream(dst[:full], src[:full])
	if full == n {
		return
	}
	// The gamma of a feedback decrypter comes from earlier ciphertext, so
	// clearing the unused bits of the input changes none of the used ones.
	tail := []byte{src[full] & tailMask(nbits)}
	s.XORKeyStream(tail, tail)
	dst[full] = tail[0] & tailMask(nbits)
}

// tailMask keeps the used bits of the last byte of an nbits-bit message.
func tailMask(nbits int) byte {
	return 0xff >> ((8 - nbits%8) % 8)
}

// Mode is the encryption mode of [EncryptWithMAC] and [DecryptWithMAC].
type Mode int

const (
	// CTR is gamma mode ("гамування", DSTU 9311:2024, 6), as [NewCTR].
	CTR Mode = iota + 1
	// CFB is gamma mode with feedback ("гамування зі зворотним зв'язком",
	// DSTU 9311:2024, 7), the CFB of crypto/cipher over the block.
	CFB
)

// EncryptWithMAC encrypts plaintext under key, sbox and the 8-byte iv in mode
// and returns the ciphertext with the macBits-bit MAC ([MACBits]) of header
// followed by plaintext, both open data under the same key, as DSTU
// 9311:2024, 8.3 has it. header is service data (an address, a timestamp, a
// synchronization vector) that the MAC covers and that is not encrypted,
// the first blocks of 8.4; it may be empty. Header and plaintext
// together are longer than 8 bytes.
func EncryptWithMAC(key []byte, sbox Sbox, mode Mode, iv, header, plaintext []byte, macBits int) (ciphertext, mac []byte, err error) {
	data := slices.Concat(header, plaintext)
	defer clear(data)
	mac, err = MAC9311(key, sbox, data, macBits)
	if err != nil {
		return nil, nil, err
	}
	s, done, err := newStream(key, sbox, mode, iv, false)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	ciphertext = make([]byte, len(plaintext))
	s.XORKeyStream(ciphertext, plaintext)
	return ciphertext, mac, nil
}

// DecryptWithMAC decrypts what [EncryptWithMAC] returned and checks mac
// against header and the plaintext. When they do not match, it returns
// ErrMACMismatch and no plaintext.
func DecryptWithMAC(key []byte, sbox Sbox, mode Mode, iv, header, ciphertext, mac []byte, macBits int) ([]byte, error) {
	s, done, err := newStream(key, sbox, mode, iv, true)
	if err != nil {
		return nil, err
	}
	defer done()
	data := make([]byte, len(header)+len(ciphertext))
	copy(data, header)
	s.XORKeyStream(data[len(header):], ciphertext)
	if err := VerifyMAC9311(key, sbox, data, 8*len(data), mac, macBits); err != nil {
		clear(data)
		return nil, err
	}
	return data[len(header):], nil
}

// newStream returns the stream of mode and a function that destroys its key.
func newStream(key []byte, sbox Sbox, mode Mode, iv []byte, decrypt bool) (cipher.Stream, func(), error) {
	if mode != CTR && mode != CFB {
		return nil, nil, fmt.Errorf("gost28147: mode %d", mode)
	}
	if len(iv) != BlockSize {
		return nil, nil, fmt.Errorf("gost28147: IV is %d bytes, want %d", len(iv), BlockSize)
	}
	b, err := NewCipher(key, sbox)
	if err != nil {
		return nil, nil, err
	}
	done := func() { Destroy(b) }
	switch {
	case mode == CTR:
		s, err := NewCTR(b, iv)
		return s, done, err
	case decrypt:
		return cipher.NewCFBDecrypter(b, iv), done, nil //nolint:staticcheck // SA1019: the mode DSTU 9311:2024 defines
	default:
		return cipher.NewCFBEncrypter(b, iv), done, nil //nolint:staticcheck // SA1019: the mode DSTU 9311:2024 defines
	}
}
