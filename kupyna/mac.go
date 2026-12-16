package kupyna

import (
	"fmt"
	"hash"
)

// NewMAC returns the DSTU 7564 MAC ("код автентифікації повідомлення") under
// key as a hash.Hash of size bytes, 32, 48 or 64. The key is size bytes long,
// as DSTU 7564:2014 В.3 requires. The MAC is Kupyna of
// PAD(K) || PAD(M) || ~K, where PAD is the Kupyna padding of the key and of the
// message on their own and ~K is the key with every bit inverted, as the
// certified cryptonite library computes it. В.3 limits the message to
// 2^96-2048 bits.
func NewMAC(key []byte, size int) (hash.Hash, error) {
	m, err := newMAC(key, size)
	if err != nil {
		return nil, err // not a nil *mac in a non-nil hash.Hash
	}
	return m, nil
}

// MACBits returns the MAC of NewMAC(key, size) of the bitLen-bit message in
// data, (bitLen+7)/8 bytes packed most significant bit first, as В.3-В.4
// define it for messages of any number of bits; the unused low bits of a
// partial last byte are ignored.
func MACBits(key, data []byte, bitLen, size int) ([]byte, error) {
	if err := checkBits(len(data), bitLen); err != nil {
		return nil, err
	}
	m, err := newMAC(key, size)
	if err != nil {
		return nil, err
	}
	writeBits(m, data, bitLen%8)
	return m.sum(nil, bitLen%8), nil
}

func newMAC(key []byte, size int) (*mac, error) {
	if size != Size256 && size != Size384 && size != Size512 {
		return nil, fmt.Errorf("kupyna: MAC size %d, want %d, %d or %d", size, Size256, Size384, Size512)
	}
	if len(key) != size {
		return nil, fmt.Errorf("kupyna: MAC key of %d bytes, want %d", len(key), size)
	}
	d := newDigest(size)
	_, _ = d.Write(key) // digest.Write never fails
	_, _ = d.Write(padding(length{lo: uint64(len(key))}, 0, d.BlockSize()))
	notKey := make([]byte, len(key))
	for i, b := range key {
		notKey[i] = ^b
	}
	return &mac{d: *d, start: *d, notKey: notKey}, nil
}

type mac struct {
	d      digest // after PAD(K) and the message so far
	start  digest // after PAD(K), for Reset
	notKey []byte
	n      length // message length in bytes
}

func (m *mac) Write(p []byte) (int, error) {
	m.n.add(len(p))
	return m.d.Write(p)
}

func (m *mac) Sum(b []byte) []byte { return m.sum(b, 0) }

// sum pads the message, tail as in padding, and hashes the inverted key.
func (m *mac) sum(b []byte, tail int) []byte {
	final := m.d
	_, _ = final.Write(padding(m.n, tail, final.BlockSize()))
	_, _ = final.Write(m.notKey)
	return append(b, final.finish(0)...)
}

func (m *mac) Reset() {
	m.d = m.start
	m.n = length{}
}

func (m *mac) Size() int      { return m.d.Size() }
func (m *mac) BlockSize() int { return m.d.BlockSize() }
