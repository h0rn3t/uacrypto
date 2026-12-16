package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"slices"
)

// The functions of this file follow DSTU 7624:2014 strictly where the rest of
// the package also accepts what UAPKI, cryptonite and IIT accept: messages of
// at least one bit, KW-p only for the lengths 15.1 gives it and only in the
// form of 15.4, and the MAC sizes of 9.1 and 12.1 in bits. Bits are packed
// most significant first, as everywhere in the package.

var errPadding = errors.New("kalyna: invalid padding")

// Pad pads the bitLen-bit message in data, (bitLen+7)/8 bytes, as Б.2 does
// for CBC (Б.1): a one bit and zero bits up to a whole number of blocks of
// blockSize bytes, 16, 32 or 64. The padding is a whole block when the
// message already ends on a block boundary. bitLen is 1 or more; unused low
// bits of a partial last byte are ignored. [Unpad] reverses it.
func Pad(data []byte, bitLen, blockSize int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	if err := checkBlockSize(blockSize); err != nil {
		return nil, err
	}
	out := make([]byte, (bitLen/8/blockSize+1)*blockSize)
	copy(out, data)
	full, r := bitLen/8, bitLen%8
	out[full] = out[full]&byte(0xff<<(8-r)) | 0x80>>r
	return out, nil
}

// Unpad removes the padding of Б.3 from padded, whole blocks of blockSize
// bytes: the trailing zero bits and the one bit before them. It returns the
// message, its unused low bits zero, and its length in bits. A padding
// without a one bit in the last block, which Pad never writes, or one that
// leaves no message returns an error. The bit length must fit in an int.
func Unpad(padded []byte, blockSize int) ([]byte, int, error) {
	if err := checkBlockSize(blockSize); err != nil {
		return nil, 0, err
	}
	if len(padded) == 0 || len(padded)%blockSize != 0 {
		return nil, 0, fmt.Errorf("kalyna: unpad of %d bytes, want whole %d-byte blocks", len(padded), blockSize)
	}
	base := len(padded) - blockSize
	bitLen, ok := lastOne(padded[base:], base)
	if !ok {
		return nil, 0, errPadding
	}
	return msbBits(padded, bitLen), bitLen, nil
}

func checkBlockSize(n int) error {
	if n != 16 && n != 32 && n != 64 {
		return fmt.Errorf("kalyna: block size %d, want 16, 32 or 64", n)
	}
	return nil
}

// lastOne scans the whole final block. Its byte offset base excludes any
// KW-p length field so only the message length must fit in an int.
func lastOne(block []byte, base int) (int, bool) {
	pos, found := 0, 0
	for i, b := range block {
		for j := range 8 {
			one := int(b>>(7-j)) & 1
			pos = subtle.ConstantTimeSelect(one, 8*i+j, pos)
			found |= one
		}
	}
	if base < 0 || base > (math.MaxInt-pos)/8 {
		return 0, false
	}
	pos += 8 * base
	return pos, found == 1 && pos > 0
}

// msbBits returns a copy of the first bitLen bits of data, the unused low
// bits of a partial last byte zero.
func msbBits(data []byte, bitLen int) []byte {
	out := slices.Clone(data[:bytesForBits(bitLen)])
	if r := bitLen % 8; r != 0 {
		out[len(out)-1] &= 0xff << (8 - r)
	}
	return out
}

// WrapPaddedStrict wraps the bitLen-bit key as KW-p (15.4), as
// [WrapPaddedBits] does, for the keys 15.1 gives KW-p: longer than one block
// and not a whole number of blocks. A key of whole blocks goes to [WrapKW].
// 15.1 also bounds the result to less than two blocks over the key, which the
// padding of 15.4 and Б.2 exceeds for some lengths; the padding wins here.
func WrapPaddedStrict(block cipher.Block, key []byte, bitLen int) ([]byte, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if err := checkKWPLength(bitLen, n); err != nil {
		return nil, err
	}
	return WrapPaddedBits(block, key, bitLen)
}

func checkKWPLength(bitLen, n int) error {
	if bitLen <= 8*n || bitLen%(8*n) == 0 {
		return fmt.Errorf("kalyna: KW-p of %d bits, 15.1 wants more than one %d-bit block and not whole blocks", bitLen, 8*n)
	}
	return nil
}

// UnwrapPaddedStrict unwraps the output of [WrapPaddedStrict] as 15.5 does:
// it checks the zero integrity block, removes the padding of Б.3 and checks
// the length field against what is left. It returns the key and its length
// in bits. The form UAPKI writes without the 80 00... block, which
// [UnwrapPadded] reads, and a key of a length 15.1 does not give KW-p return
// ErrAuthentication and a nil key, as does any other mismatch.
func UnwrapPaddedStrict(block cipher.Block, wrapped []byte) ([]byte, int, error) {
	body, err := UnwrapKW(block, wrapped)
	if err != nil {
		return nil, 0, err
	}
	defer clear(body)
	n := block.BlockSize()
	base := len(body) - n
	bitLen, ok := lastOne(body[base:], base-n/2)
	if !ok || checkKWPLength(bitLen, n) != nil {
		return nil, 0, ErrAuthentication
	}
	key, err := unpadKey(body, bitLen, n)
	if err != nil {
		return nil, 0, err
	}
	return key, bitLen, nil
}

// CMACStrict returns the macBits-bit CMAC (section 9) of the bitLen-bit
// message in data, as [CMACBits] computes it, with the limits of 9.1: one
// message bit at least, and macBits one of 64, 128, 256, 384 and 512, up to
// the block size.
func CMACStrict(block cipher.Block, data []byte, bitLen, macBits int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	switch macBits {
	case 64, 128, 256, 384, 512:
		if macBits <= 8*n {
			return cmac(block, data, bitLen%8, macBits/8)
		}
	}
	return nil, fmt.Errorf("kalyna: CMAC of %d bits, want 64, 128, 256, 384 or 512 up to %d", macBits, 8*n)
}

// GMACStrict returns the macBits-bit GMAC (12.1) of the bitLen-bit message in
// data, one bit at least: the first macBits bits of the tag, 64 through the
// block size, in (macBits+7)/8 bytes whose unused low bits are zero.
func GMACStrict(block cipher.Block, data []byte, bitLen, macBits int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	g, err := NewGCMStrict(block, macBits)
	if err != nil {
		return nil, err
	}
	return g.mac(data, bitLen%8)
}

// NewGCMStrict returns GCM as [NewGCM] does, with the limits of 12.1: a tag of
// tagBits bits, 64 through the block size, in (tagBits+7)/8 bytes whose unused
// low bits are zero (Open rejects a tag with any of them set), and a message
// whose open and confidential parts are not both empty.
func NewGCMStrict(block cipher.Block, tagBits int) (*GCM, error) {
	return newGCM(block, tagBits, false, true)
}
