package kalyna

import (
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
)

// CMAC returns the DSTU 7624 MAC ("вироблення імітовставки") of data,
// truncated to macSize bytes, 8 through the block size. data is chained
// through the cipher as in CBC; the last block is masked with E(0) before it
// is encrypted. A partial last block is padded with 80 00... and masked with
// E(01 00...) instead, as the examples of the standard, the certified
// cryptonite library and IIT compute it. An empty message has the MAC of one
// all-zero block.
func CMAC(block cipher.Block, data []byte, macSize int) ([]byte, error) {
	return cmac(block, data, 0, macSize)
}

// CMACBits authenticates bitLen bits packed most significant bit first.
// Unused low bits in the last byte are ignored. macSize is in bytes.
func CMACBits(block cipher.Block, data []byte, bitLen, macSize int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	return cmac(block, data, bitLen%8, macSize)
}

func cmac(block cipher.Block, data []byte, tail, macSize int) ([]byte, error) {
	n, err := blockBytes(block)
	if err != nil {
		return nil, err
	}
	if macSize < 8 || macSize > n {
		return nil, fmt.Errorf("kalyna: MAC size %d, want 8..%d", macSize, n)
	}

	padded := tail != 0 || len(data)%n != 0
	mask := make([]byte, n)
	if padded {
		mask[0] = 1
	}
	block.Encrypt(mask, mask)
	mac := make([]byte, n)
	last := make([]byte, n)
	for off := 0; ; off += n {
		end := min(off+n, len(data))
		if end < len(data) {
			subtle.XORBytes(mac, mac, data[off:end])
			block.Encrypt(mac, mac)
			continue
		}
		copy(last, data[off:end])
		if tail != 0 {
			last[end-off-1] &= 0xff << (8 - tail)
			last[end-off-1] |= 0x80 >> tail
		} else if padded {
			last[end-off] = 0x80
		}
		subtle.XORBytes(mac, mac, last)
		subtle.XORBytes(mac, mac, mask)
		block.Encrypt(mac, mac)
		break
	}
	clear(mask)
	clear(last)
	out := make([]byte, macSize)
	copy(out, mac)
	clear(mac)
	return out, nil
}

// GMAC returns the DSTU 7624 GMAC of data, macSize bytes long, 8 through the
// block size: the GCM tag of data as additional data with no ciphertext.
func GMAC(block cipher.Block, data []byte, macSize int) ([]byte, error) {
	return gmac(block, data, 0, macSize)
}

// GMACBits authenticates bitLen bits in MSB-first order. macSize is in bytes.
func GMACBits(block cipher.Block, data []byte, bitLen, macSize int) ([]byte, error) {
	if err := checkBits(data, bitLen); err != nil {
		return nil, err
	}
	return gmac(block, data, bitLen%8, macSize)
}

func gmac(block cipher.Block, data []byte, tail, macSize int) ([]byte, error) {
	g, err := NewGCM(block, macSize)
	if err != nil {
		return nil, err
	}
	if err := fitsUint32(len(data)); err != nil {
		return nil, err
	}
	return g.tag(nil, data, nil, tail, 0)[:macSize], nil
}
