// Package kupyna implements the Kupyna hash function defined in
// DSTU 7564:2014 with 256-, 384- and 512-bit digests, and with [New] every
// digest size of section 5, 8 through 512 bits.
//
// The implementation is a port of DSTU7564Digest from Bouncy Castle and
// produces the same digests. [NewMAC] is the MAC of DSTU 7564 with a key.
// Section 7 hashes messages of any number of bits: [SumBits] and [MACBits]
// take them packed most significant bit first, as annex Б pads them.
package kupyna

import (
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"math/bits"

	"github.com/h0rn3t/uacrypto/internal/spn"
)

// Digest sizes in bytes.
const (
	Size256 = 32
	Size384 = 48
	Size512 = 64
)

// digest keeps the state as columns of 8 bytes (little-endian words in Bouncy
// Castle): 8 columns and 10 rounds for Kupyna-256, 16 columns and 14 rounds
// for longer digests.
type digest struct {
	size    int // digest size in bytes
	columns int
	rounds  int
	state   [16][8]byte
	buf     [128]byte
	nbuf    int
	n       length
}

// length is a message length in bytes, wider than 64 bits so that it holds
// the 2^96-1 bits of section 7. Longer messages wrap the length field.
type length struct{ hi, lo uint64 }

func (l *length) add(n int) {
	var carry uint64
	l.lo, carry = bits.Add64(l.lo, uint64(n), 0) //nolint:gosec // G115: a slice length is not negative
	l.hi += carry
}

func newDigest(size int) *digest {
	d := &digest{size: size}
	d.Reset()
	return d
}

// New returns Kupyna with a digest of size bytes, 1 through 64: the
// 8·size-bit hash of section 5, the last size bytes of the output
// transformation.
func New(size int) (hash.Hash, error) {
	if err := checkSize(size); err != nil {
		return nil, err
	}
	return newDigest(size), nil
}

func checkSize(size int) error {
	if size < 1 || size > Size512 {
		return fmt.Errorf("kupyna: digest size %d, want 1..%d bytes", size, Size512)
	}
	return nil
}

// SumBits returns the Kupyna digest of size bytes, 1 through 64, of the
// bitLen-bit message in data, (bitLen+7)/8 bytes packed most significant bit
// first; the unused low bits of a partial last byte are ignored.
func SumBits(size int, data []byte, bitLen int) ([]byte, error) {
	if err := checkSize(size); err != nil {
		return nil, err
	}
	if err := checkBits(len(data), bitLen); err != nil {
		return nil, err
	}
	d := newDigest(size)
	writeBits(d, data, bitLen%8)
	return d.finish(bitLen % 8), nil
}

func checkBits(dataLen, bitLen int) error {
	want := bitLen / 8
	if bitLen%8 != 0 {
		want++
	}
	if bitLen < 0 || want != dataLen {
		return fmt.Errorf("kupyna: %d-bit message in %d bytes", bitLen, dataLen)
	}
	return nil
}

// writeBits writes data, whose last byte holds tail message bits when tail is
// not zero, and in that byte the one bit that starts the padding.
func writeBits(w io.Writer, data []byte, tail int) {
	if tail == 0 {
		_, _ = w.Write(data) // digest and mac writes never fail
		return
	}
	last := len(data) - 1
	_, _ = w.Write(data[:last])
	_, _ = w.Write([]byte{data[last]&(0xff<<(8-tail)) | 0x80>>tail})
}

// New256 returns a Kupyna-256 hash.Hash.
func New256() hash.Hash { return newDigest(Size256) }

// New384 returns a Kupyna-384 hash.Hash.
func New384() hash.Hash { return newDigest(Size384) }

// New512 returns a Kupyna-512 hash.Hash.
func New512() hash.Hash { return newDigest(Size512) }

// Sum256 returns the Kupyna-256 digest of data.
func Sum256(data []byte) [Size256]byte { return [Size256]byte(sum(Size256, data)) }

// Sum384 returns the Kupyna-384 digest of data.
func Sum384(data []byte) [Size384]byte { return [Size384]byte(sum(Size384, data)) }

// Sum512 returns the Kupyna-512 digest of data.
func Sum512(data []byte) [Size512]byte { return [Size512]byte(sum(Size512, data)) }

func sum(size int, data []byte) []byte {
	d := newDigest(size)
	_, _ = d.Write(data) // never returns an error
	return d.finish(0)
}

func (d *digest) Size() int      { return d.size }
func (d *digest) BlockSize() int { return d.columns * 8 }

func (d *digest) Reset() {
	columns, rounds := 8, 10
	if d.size > Size256 {
		columns, rounds = 16, 14
	}
	*d = digest{size: d.size, columns: columns, rounds: rounds}
	d.state[0][0] = byte(columns * 8)
}

func (d *digest) Write(p []byte) (int, error) {
	written := len(p)
	bs := d.BlockSize()
	d.n.add(len(p))
	if d.nbuf > 0 {
		k := copy(d.buf[d.nbuf:bs], p)
		d.nbuf += k
		p = p[k:]
		if d.nbuf < bs {
			return written, nil
		}
		d.block(d.buf[:bs])
		d.nbuf = 0
	}
	for len(p) >= bs {
		d.block(p[:bs])
		p = p[bs:]
	}
	d.nbuf = copy(d.buf[:], p)
	return written, nil
}

func (d *digest) Sum(b []byte) []byte {
	final := *d
	return append(b, final.finish(0)...)
}

// finish pads the message (a one bit, zeros, the 96-bit little-endian bit
// length), processes the last blocks and applies the output transformation
// state ⊕ P(state). The digest is the last size bytes of the result. tail is
// as in padding.
func (d *digest) finish(tailBits int) []byte {
	bs := d.BlockSize()
	tail := append(d.buf[:d.nbuf:d.nbuf], padding(d.n, tailBits, bs)...)
	for off := 0; off < len(tail); off += bs {
		d.block(tail[off : off+bs])
	}

	t := d.state
	permuteP(t[:d.columns], d.rounds)
	out := make([]byte, 0, bs)
	for c := range d.columns {
		for r := range 8 {
			out = append(out, d.state[c][r]^t[c][r])
		}
	}
	return out[bs-d.size:]
}

// padding is what follows a message of n bytes to fill its last block of bs
// bytes: 0x80, zeros and the 96-bit little-endian bit length. When tail is
// not zero, the last of the n bytes holds only tail message bits and already
// the one bit (writeBits), so the padding starts with the zeros.
func padding(n length, tail, bs int) []byte {
	lead := 0
	if tail == 0 {
		lead = 1
	}
	// bs divides 2^64, so n.lo alone gives the remainder.
	zeros := (bs - int((n.lo%uint64(bs)+uint64(lead)+12)%uint64(bs))) % bs //nolint:gosec // G115: the remainder is below bs
	out := make([]byte, lead+zeros, lead+zeros+12)
	if lead == 1 {
		out[0] = 0x80
	}
	unused := uint64((8 - tail) % 8) //nolint:gosec // G115: tail is 0..7
	lo, borrow := bits.Sub64(n.lo<<3, unused, 0)
	hi := (n.hi<<3 | n.lo>>61) - borrow
	out = binary.LittleEndian.AppendUint64(out, lo)
	return binary.LittleEndian.AppendUint32(out, uint32(hi)) //nolint:gosec // G115: the field keeps 96 bits
}

// block is the compression function: state ⊕ P(state ⊕ m) ⊕ Q(m).
func (d *digest) block(m []byte) {
	var msg, mixed [16][8]byte
	for c := range d.columns {
		copy(msg[c][:], m[8*c:])
		for r := range 8 {
			mixed[c][r] = d.state[c][r] ^ msg[c][r]
		}
	}
	permuteP(mixed[:d.columns], d.rounds)
	permuteQ(msg[:d.columns], d.rounds)
	for c := range d.columns {
		for r := range 8 {
			d.state[c][r] ^= mixed[c][r] ^ msg[c][r]
		}
	}
}

// permuteP is the permutation T⊕: round constants are XORed into the first row.
func permuteP(s [][8]byte, rounds int) {
	for round := range rounds {
		for c := range s {
			s[c][0] ^= byte(c<<4 ^ round) //nolint:gosec // G115: c < 16 and round < 14, the value fits a byte
		}
		mixRound(s)
	}
}

// permuteQ is the permutation T+: round constants are added to each column modulo 2^64.
func permuteQ(s [][8]byte, rounds int) {
	n := len(s)
	for round := range rounds {
		for c := range s {
			rc := uint64((n-1-c)<<4^round)<<56 | 0x00F0F0F0F0F0F0F3 //nolint:gosec // G115: c < n <= 16 and round < 14, the value is non-negative
			binary.LittleEndian.PutUint64(s[c][:], binary.LittleEndian.Uint64(s[c][:])+rc)
		}
		mixRound(s)
	}
}

// mixRound applies SubBytes, ShiftBytes and MixColumns of one round.
func mixRound(s [][8]byte) {
	n := len(s)
	var shifted [16][8]byte
	for r := range 8 {
		shift := r
		if r == 7 && n == 16 {
			shift = 11
		}
		for c := range n {
			shifted[(c+shift)%n][r] = spn.Lookup(&spn.Sbox[r%4], s[c][r])
		}
	}
	for c := range n {
		spn.MixColumn(&spn.MDS, &shifted[c])
		s[c] = shifted[c]
	}
}
