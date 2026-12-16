package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
)

// bytesForBits rounds a positive bit length up without overflowing at MaxInt.
func bytesForBits(bitLen int) int { return (bitLen-1)/8 + 1 }

func checkBits(data []byte, bitLen int) error {
	if bitLen < 1 || bytesForBits(bitLen) != len(data) {
		return fmt.Errorf("kalyna: invalid length of %d bits in %d bytes", bitLen, len(data))
	}
	return nil
}

// XORKeyStreamBits applies a CTR or OFB stream to a final message fragment.
// The most significant bits of the last byte are used. The stream consumes
// that entire byte, and the unused low output bits are cleared.
func XORKeyStreamBits(stream cipher.Stream, data []byte, bitLen int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	dst := make([]byte, len(data))
	stream.XORKeyStream(dst, data)
	if r := bitLen % 8; r != 0 {
		dst[len(dst)-1] &= 0xff << (8 - r)
	}
	return dst, nil
}

// WrapPaddedBits wraps a key of bitLen bits as KW-p (15.4). Bits are
// packed most significant first. Unused low bits are ignored.
func WrapPaddedBits(block cipher.Block, key []byte, bitLen int) ([]byte, error) {
	if err := checkBits(key, bitLen); err != nil {
		return nil, err
	}
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	padded := paddedBits(key, bitLen, n)
	defer clear(padded)
	return WrapKW(block, padded)
}

// UnwrapPaddedBits requires the expected key length in bits and checks
// the entire length field and padding of 15.4. For old byte-oriented
// records without the final padding block, use UnwrapPadded.
func UnwrapPaddedBits(block cipher.Block, wrapped []byte, bitLen int) ([]byte, error) {
	if bitLen <= 0 {
		return nil, fmt.Errorf("kalyna: invalid KW-p length %d", bitLen)
	}
	body, err := UnwrapKW(block, wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return unpadKey(body, bitLen, block.BlockSize())
}

// unpadKey returns the bitLen-bit key at the start of body, the unwrapped
// blocks before the integrity block, after checking that the rest of body is
// its length field and padding as WrapPaddedBits writes them.
func unpadKey(body []byte, bitLen, n int) ([]byte, error) {
	size := bytesForBits(bitLen)
	if size > len(body) {
		return nil, ErrAuthentication
	}
	want := paddedBits(body[:size], bitLen, n)
	defer clear(want)
	if subtle.ConstantTimeCompare(body, want) != 1 {
		return nil, ErrAuthentication
	}
	return msbBits(body, bitLen), nil
}

// The length field begins immediately after the last key bit, possibly
// in the middle of a byte. The mandatory one bit follows the field.
func paddedBits(key []byte, bitLen, n int) []byte {
	full, r := bitLen/8, bitLen%8
	buf := make([]byte, (full+n/2)/n*n+n)
	copy(buf, key)
	buf[full] &= byte(0xff << (8 - r))
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(bitLen)) //nolint:gosec // G115: checked positive bit length.
	for i, v := range length {
		buf[full+i] |= v >> r
		buf[full+i+1] = v << (8 - r)
	}
	buf[full+n/2] |= 0x80 >> r
	return buf
}
