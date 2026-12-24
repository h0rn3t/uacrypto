package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
)

// WrapKW wraps key under the key already set on block as KW (15.2). key must
// be a whole, positive number of blocks; [WrapPadded] wraps a key of any other
// length. A zero integrity block is appended before wrapping, so the result
// is one block longer than key.
//
// From 21 blocks on (336, 672 or 1344 bytes, the padding of KW-p included)
// the result differs from that of UAPKI and cryptonite, which keep only the
// low byte of the step counter, where formula (30) has half a block of it.
// Neither side then unwraps the keys of the other.
func WrapKW(block cipher.Block, key []byte) ([]byte, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 || len(key)%n != 0 {
		return nil, fmt.Errorf("kalyna: KW key length %d is not a positive multiple of the %d-byte block; use WrapPadded", len(key), n)
	}
	buf := make([]byte, len(key)+n)
	defer clear(buf)
	copy(buf, key)
	return wrap(block, buf)
}

// WrapPadded wraps key, which is not empty, under the key already set on
// block as KW-p (15.4): key is followed by its length in bits, little-endian
// over half a block, and then by 80 00... (Б.2), a whole block of it when key
// and length already end on a block boundary. The padded key is wrapped as
// [WrapKW] wraps a key. [UnwrapPadded] reverses it; [UnwrapKW] would return the
// padded key.
func WrapPadded(block cipher.Block, key []byte) ([]byte, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, errors.New("kalyna: wrap of an empty key")
	}
	padded := (len(key)+n/2)/n*n + n
	buf := make([]byte, padded+n)
	defer clear(buf)
	copy(buf, key)
	copy(buf[len(key):], keyTrailer(len(key), padded, n))
	return wrap(block, buf)
}

// keyTrailer is what follows a key of keyLen bytes up to padded: its bit
// length over half a block, then 80 00... when padded leaves room for it.
func keyTrailer(keyLen, padded, n int) []byte {
	trailer := make([]byte, padded-keyLen)
	binary.LittleEndian.PutUint64(trailer, uint64(keyLen)*8) //nolint:gosec // G115: a slice length is not negative
	if len(trailer) > n/2 {
		trailer[n/2] = 0x80
	}
	return trailer
}

// UnwrapKW unwraps wrapped, the output of [WrapKW], under the key already set on
// block as KW (15.3) and checks the zero integrity block. wrapped must be a
// multiple of the block, two blocks or more. A checksum mismatch returns
// ErrAuthentication and a nil key. UnwrapKW removes no padding: the output of
// [WrapPadded] passes its check and comes back padded, so the receiver has to
// know which of the two the sender used.
func UnwrapKW(block cipher.Block, wrapped []byte) ([]byte, error) {
	out, err := unwrap(block, wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(out)
	return slices.Clone(out[:len(out)-block.BlockSize()]), nil
}

// UnwrapPadded unwraps wrapped, the output of [WrapPadded], as KW-p (15.5):
// it checks the zero integrity block and removes the padding (Б.3), checking
// the length field. It also reads the form UAPKI and uacrypto up to v0.0.17
// write for a key whose length and length field end on a block boundary: the
// key and its length with no 80 00... block. A checksum mismatch or a padding
// of neither form returns ErrAuthentication and a nil key.
func UnwrapPadded(block cipher.Block, wrapped []byte) ([]byte, error) {
	out, err := unwrap(block, wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(out)
	n := block.BlockSize()
	keyLen, ok := keyLength(out[:len(out)-n], n)
	if !ok {
		return nil, ErrAuthentication
	}
	return slices.Clone(out[:keyLen]), nil
}

// keyLength returns the length of the key in body, the unwrapped blocks
// before the integrity block, and whether body ends in a padding of either
// form; at most one of the paddings fits. Every possible padding is compared
// in full, so the time does not depend on the key bytes.
func keyLength(body []byte, n int) (int, bool) {
	keyLen, found := 0, 0
	if l := len(body) - n/2; l > 0 {
		match := subtle.ConstantTimeCompare(body[l:], keyTrailer(l, len(body), n))
		keyLen = subtle.ConstantTimeSelect(match, l, keyLen)
		found |= match
	}
	for pad := 1; pad <= n; pad++ {
		l := len(body) - n/2 - pad
		if l <= 0 {
			continue
		}
		match := subtle.ConstantTimeCompare(body[l:], keyTrailer(l, len(body), n))
		keyLen = subtle.ConstantTimeSelect(match, l, keyLen)
		found |= match
	}
	return keyLen, found == 1
}

// wrap wraps buf, the key with its padding and a zero integrity block.
func wrap(block cipher.Block, buf []byte) ([]byte, error) {
	steps, err := wrapSteps(2 * (len(buf) / block.BlockSize()))
	if err != nil {
		return nil, err
	}
	return wrapBlocks(block, buf, steps, true), nil
}

// unwrap unwraps wrapped and checks the zero integrity block it ends in.
func unwrap(block cipher.Block, wrapped []byte) ([]byte, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < 2*n || len(wrapped)%n != 0 {
		return nil, fmt.Errorf("kalyna: unwrap length %d is not a multiple of the %d-byte block of two blocks or more", len(wrapped), n)
	}
	steps, err := wrapSteps(2 * (len(wrapped) / n))
	if err != nil {
		return nil, err
	}
	out := wrapBlocks(block, wrapped, steps, false)
	if subtle.ConstantTimeCompare(out[len(out)-n:], make([]byte, n)) != 1 {
		clear(out)
		return nil, ErrAuthentication
	}
	return out, nil
}

func wrapSteps(halves int) (int, error) {
	if halves < 2 || uint64(halves-1) > min(uint64(math.MaxUint32), uint64(math.MaxInt))/6 {
		return 0, errors.New("kalyna: wrap input longer than the 32-bit step counter")
	}
	return (halves - 1) * 6, nil
}

// wrapBlocks runs the DSTU 7624 wrap permutation. encrypt selects wrapping;
// unwrapping walks the steps backward and decrypts. The step counter is a
// little-endian uint32, XORed into the first four bytes of the second half.
func wrapBlocks(block cipher.Block, data []byte, steps int, encrypt bool) []byte {
	half := block.BlockSize() / 2
	b, halves := splitHalves(data, half)
	buf := make([]byte, half*2)
	for j := range steps {
		if encrypt {
			copy(buf[:half], b)
			copy(buf[half:], halves[0])
			block.Encrypt(buf, buf)
			xorStep(buf[half:], j+1)
			copy(b, buf[half:])
			shiftLeft(halves, buf[:half])
			continue
		}
		copy(buf[:half], halves[len(halves)-1])
		copy(buf[half:], b)
		xorStep(buf[half:], steps-j)
		block.Decrypt(buf, buf)
		copy(b, buf[:half])
		shiftRight(halves, buf[half:])
	}
	clear(buf)
	out := joinHalves(b, halves)
	clear(b)
	for _, h := range halves {
		clear(h)
	}
	return out
}

func splitHalves(data []byte, half int) ([]byte, [][]byte) {
	b := make([]byte, half)
	copy(b, data[:half])
	halves := make([][]byte, len(data)/half-1)
	for i := range halves {
		halves[i] = make([]byte, half)
		copy(halves[i], data[(i+1)*half:(i+2)*half])
	}
	return b, halves
}

func joinHalves(b []byte, halves [][]byte) []byte {
	out := make([]byte, len(b)*(len(halves)+1))
	copy(out, b)
	for i, h := range halves {
		copy(out[(i+1)*len(b):], h)
	}
	return out
}

func shiftLeft(halves [][]byte, fill []byte) {
	reused := halves[0]
	copy(halves, halves[1:])
	halves[len(halves)-1] = reused
	copy(reused, fill)
}

func shiftRight(halves [][]byte, fill []byte) {
	reused := halves[len(halves)-1]
	for i := len(halves) - 1; i > 0; i-- {
		halves[i] = halves[i-1]
	}
	halves[0] = reused
	copy(reused, fill)
}

func xorStep(dst []byte, step int) {
	var counter [4]byte
	binary.LittleEndian.PutUint32(counter[:], len32(step))
	subtle.XORBytes(dst[:4], dst[:4], counter[:])
}
