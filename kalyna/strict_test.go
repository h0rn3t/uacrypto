package kalyna_test

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/h0rn3t/uacrypto/kalyna"
)

// The padding of Б.2 and its removal by Б.3, laid out by hand.
func TestPad(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		data   []byte
		bitLen int
		want   string
	}{
		{"3 bytes", []byte{1, 2, 3}, 24, "01020380000000000000000000000000"},
		{"3 bits, unused bits ignored", []byte{0xff}, 3, "f0000000000000000000000000000000"},
		{"15 bytes and 7 bits", append(sequence(1, 15), 0xff), 127, "0102030405060708090a0b0c0d0e0fff"},
		{"whole block", sequence(1, 16), 128, "0102030405060708090a0b0c0d0e0f10" + "80000000000000000000000000000000"},
	} {
		got, err := kalyna.Pad(tt.data, tt.bitLen, 16)
		if err != nil {
			t.Fatalf("Pad(%x, %d, 16) error = %v", tt.data, tt.bitLen, err)
		}
		equalHex(t, tt.name, got, tt.want)
		want := bytes.Clone(tt.data)
		if r := tt.bitLen % 8; r != 0 {
			want[len(want)-1] &= 0xff << (8 - r)
		}
		back, bitLen, err := kalyna.Unpad(got, 16)
		if err != nil || bitLen != tt.bitLen || !bytes.Equal(back, want) {
			t.Errorf("Unpad(%x, 16) = %x, %d, %v; want %x, %d", got, back, bitLen, err, want, tt.bitLen)
		}
	}
}

func TestPadInvalid(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		data              []byte
		bitLen, blockSize int
	}{
		{nil, 0, 16},       // Б.2 pads N ≥ 1 bits
		{[]byte{1}, 9, 16}, // the bits do not fit
		{[]byte{1}, 8, 24}, // not a Kalyna block
	} {
		if got, err := kalyna.Pad(tt.data, tt.bitLen, tt.blockSize); err == nil {
			t.Errorf("Pad(%x, %d, %d) = %x, want error", tt.data, tt.bitLen, tt.blockSize, got)
		}
	}
	oneEarlier := make([]byte, 32)
	oneEarlier[3] = 0x80
	for _, padded := range [][]byte{
		nil,
		make([]byte, 16), // no one bit
		append([]byte{0x80}, make([]byte, 15)...), // N = 0
		make([]byte, 17), // not whole blocks
		oneEarlier,       // Б.2 leaves the one bit in the last block
	} {
		if got, n, err := kalyna.Unpad(padded, 16); err == nil {
			t.Errorf("Unpad(%x, 16) = %x, %d, nil; want error", padded, got, n)
		}
	}
	if got, n, err := kalyna.Unpad(make([]byte, 24), 24); err == nil {
		t.Errorf("Unpad(24 bytes, 24) = %x, %d, nil; want error", got, n)
	}
}

// DSTU 7624 CBC over the examples: the partial ones padded by Pad and
// unpadded by Unpad (Б.1).
func TestStandardCBCPadding(t *testing.T) {
	t.Parallel()
	for _, e := range examples(t, "cbc_data") {
		n := len(e.IV)
		if len(e.Data)%n == 0 {
			continue
		}
		b := newBlock(t, n, e.Key)
		plain, err := kalyna.Pad(e.Data, 8*len(e.Data), n)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(plain))
		cipher.NewCBCEncrypter(b, e.IV).CryptBlocks(got, plain)
		if !bytes.Equal(got, e.Want) {
			t.Errorf("CBC encrypt(key %x, iv %x, %x) = %x, want %x", e.Key, e.IV, e.Data, got, e.Want)
		}
		cipher.NewCBCDecrypter(b, e.IV).CryptBlocks(got, e.Want)
		back, bitLen, err := kalyna.Unpad(got, n)
		if err != nil || bitLen != 8*len(e.Data) || !bytes.Equal(back, e.Data) {
			t.Errorf("CBC decrypt and Unpad(key %x, %x) = %x, %d, %v; want %x", e.Key, e.Want, back, bitLen, err, e.Data)
		}
	}
}

// 15.1 sends a key of whole blocks to KW and a key shorter than a block
// nowhere; KW-p takes the rest.
func TestWrapPaddedStrictDomain(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 16)
	for _, tt := range []struct {
		bitLen int
		ok     bool
	}{
		{8, false}, {127, false}, {128, false}, {129, true}, {192, true}, {256, false}, {263, true},
	} {
		key := sequence(1, (tt.bitLen+7)/8)
		wrapped, err := kalyna.WrapPaddedStrict(b, key, tt.bitLen)
		if (err == nil) != tt.ok {
			t.Errorf("WrapPaddedStrict(%d bits) error = %v, want ok %v", tt.bitLen, err, tt.ok)
		}
		if !tt.ok {
			// WrapPadded writes the lengths 15.1 sends elsewhere too.
			if wrapped, err = kalyna.WrapPaddedBits(b, key, tt.bitLen); err != nil {
				t.Fatal(err)
			}
		}
		got, bitLen, err := kalyna.UnwrapPaddedStrict(b, wrapped)
		if tt.ok && (err != nil || bitLen != tt.bitLen || len(got) != len(key)) {
			t.Errorf("UnwrapPaddedStrict(%d bits) = %x, %d, %v", tt.bitLen, got, bitLen, err)
		}
		if !tt.ok && (got != nil || !errors.Is(err, kalyna.ErrAuthentication)) {
			t.Errorf("UnwrapPaddedStrict(%d bits) = %x, %d, %v; want ErrAuthentication", tt.bitLen, got, bitLen, err)
		}
	}
	if got, err := kalyna.WrapPaddedStrict(b, sequence(1, 18), 145); err == nil {
		t.Errorf("WrapPaddedStrict(18 bytes, 145 bits) = %x, want error", got)
	}
}

func TestStandardWrapStrict(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 32)
	key := append(sequence(32, 39), 0x40)
	ct, err := kalyna.WrapPaddedStrict(b, key, 314)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.11.2.3", ct, "37e3eecb91150c6fa04cfd19d6fc57b7168c9fa5c5ed18601c68ee4afd7301f8c8c51d7a0a5cd34f6fab0d8af11845cc1e4b16e0489fda1d76ba4efcfd161f76")
	if got, n, err := kalyna.UnwrapPaddedStrict(b, ct); err != nil || n != 314 || !bytes.Equal(got, key) {
		t.Errorf("В.11.2.4 = %x, %d, %v", got, n, err)
	}
	for _, e := range examples(t, "kw_data") {
		if len(e.Data)%e.BlockSize == 0 {
			continue
		}
		b := newBlock(t, e.BlockSize, e.Key)
		got, err := kalyna.WrapPaddedStrict(b, e.Data, 8*len(e.Data))
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("WrapPaddedStrict(key %x, %d bytes) = %x, %v; want %x", e.Key, len(e.Data), got, err, e.Want)
		}
		back, n, err := kalyna.UnwrapPaddedStrict(b, e.Want)
		if err != nil || n != 8*len(e.Data) || !bytes.Equal(back, e.Data) {
			t.Errorf("UnwrapPaddedStrict(key %x, %x) = %x, %d, %v; want %x", e.Key, e.Want, back, n, err, e.Data)
		}
	}
}

// The form UAPKI and uacrypto up to v0.0.17 write when the key and its length
// end on a block boundary: no 80 00... block. Zero key, 24 zero bytes.
func TestUnwrapPaddedStrictLegacy(t *testing.T) {
	t.Parallel()
	b := newBlock(t, 16, make([]byte, 16))
	body := binary.LittleEndian.AppendUint64(make([]byte, 24), 192)
	wrapped := mustWrapKW(t, b, body)
	if got, err := kalyna.UnwrapPadded(b, wrapped); err != nil || len(got) != 24 {
		t.Errorf("UnwrapPadded(legacy) = %x, %v; want 24 bytes", got, err)
	}
	if got, n, err := kalyna.UnwrapPaddedStrict(b, wrapped); got != nil || n != 0 || !errors.Is(err, kalyna.ErrAuthentication) {
		t.Errorf("UnwrapPaddedStrict(legacy) = %x, %d, %v; want ErrAuthentication", got, n, err)
	}
}

func TestUnwrapPaddedStrictTampered(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 16)
	body := make([]byte, 48)
	copy(body, sequence(1, 24))
	body[24], body[32] = 0xc0, 0x80 // the length 192, then the one bit
	if _, n, err := kalyna.UnwrapPaddedStrict(b, mustWrapKW(t, b, body)); err != nil || n != 192 {
		t.Fatalf("UnwrapPaddedStrict(untouched) = %d, %v; want 192, nil", n, err)
	}
	for _, i := range []int{24, 31, 32, 33, 47} {
		body[i] ^= 1
		if got, n, err := kalyna.UnwrapPaddedStrict(b, mustWrapKW(t, b, body)); got != nil || !errors.Is(err, kalyna.ErrAuthentication) {
			t.Errorf("changed padded byte %d: %x, %d, %v; want ErrAuthentication", i, got, n, err)
		}
		body[i] ^= 1
	}
	wrapped := mustWrapKW(t, b, body)
	wrapped[0] ^= 1
	if _, _, err := kalyna.UnwrapPaddedStrict(b, wrapped); !errors.Is(err, kalyna.ErrAuthentication) {
		t.Errorf("changed ciphertext: %v, want ErrAuthentication", err)
	}
}

func mustWrapKW(t *testing.T, b cipher.Block, body []byte) []byte {
	t.Helper()
	ct, err := kalyna.WrapKW(b, body)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func TestCMACStrict(t *testing.T) {
	t.Parallel()
	for _, e := range examples(t, "cmac_data") {
		got, err := kalyna.CMACStrict(newBlock(t, e.BlockSize, e.Key), e.Data, 8*len(e.Data), 8*e.Q)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("CMACStrict(key %x, %d bytes, %d) = %x, %v; want %x", e.Key, len(e.Data), 8*e.Q, got, err, e.Want)
		}
	}
	h, err := kalyna.CMACStrict(mustCipher(t, 32, 32), sequence(32, 72), 570, 128)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.5.3", h, "ca99cb52ddf2aa392a97159456485aa7")
	if h, err := kalyna.CMACStrict(mustCipher(t, 64, 64), sequence(1, 3), 24, 384); err != nil || len(h) != 48 {
		t.Errorf("CMACStrict(384 bits) = %x, %v; want 48 bytes", h, err)
	}
	b := mustCipher(t, 16, 16)
	for _, tt := range []struct {
		data            []byte
		bitLen, macBits int
	}{
		{nil, 0, 128},             // 9.1: one bit at least
		{sequence(1, 3), 24, 96},  // not a size 9.1 lists
		{sequence(1, 3), 24, 256}, // longer than the block
		{sequence(1, 3), 16, 128}, // three bytes for 16 bits
	} {
		if h, err := kalyna.CMACStrict(b, tt.data, tt.bitLen, tt.macBits); err == nil {
			t.Errorf("CMACStrict(%x, %d, %d) = %x, want error", tt.data, tt.bitLen, tt.macBits, h)
		}
	}
}

func TestGMACStrict(t *testing.T) {
	t.Parallel()
	for _, e := range examples(t, "gmac_data") {
		got, err := kalyna.GMACStrict(newBlock(t, e.BlockSize, e.Key), e.Data, 8*len(e.Data), 8*e.Q)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("GMACStrict(key %x, %d bytes, %d) = %x, %v; want %x", e.Key, len(e.Data), 8*e.Q, got, err, e.Want)
		}
	}
	b := mustCipher(t, 16, 16)
	data := sequence(1, 20)
	whole, err := kalyna.GMAC(b, data, 13)
	if err != nil {
		t.Fatal(err)
	}
	whole[12] &= 0xf0 // a 100-bit tag is the first 100 bits of the 13-byte one
	if got, err := kalyna.GMACStrict(b, data, 160, 100); err != nil || !bytes.Equal(got, whole) {
		t.Errorf("GMACStrict(100 bits) = %x, %v; want %x", got, err, whole)
	}
	for _, tt := range []struct {
		data            []byte
		bitLen, macBits int
	}{
		{nil, 0, 128}, // 12.1: one bit at least
		{data, 160, 63},
		{data, 160, 129},
		{data, 152, 128}, // 20 bytes for 152 bits
	} {
		if h, err := kalyna.GMACStrict(b, tt.data, tt.bitLen, tt.macBits); err == nil {
			t.Errorf("GMACStrict(%x, %d, %d) = %x, want error", tt.data, tt.bitLen, tt.macBits, h)
		}
	}
}

func TestGCMStrict(t *testing.T) {
	t.Parallel()
	for _, e := range examples(t, "gcm_data") {
		g, err := kalyna.NewGCMStrict(newBlock(t, len(e.IV), e.Key), 8*e.Q)
		if err != nil {
			t.Fatalf("NewGCMStrict(%d bits): %v", 8*e.Q, err)
		}
		want := append(bytes.Clone(e.WantCip), e.WantTag...)
		if got, err := g.Seal(e.IV, e.PlainData, e.AuthData); err != nil || !bytes.Equal(got, want) {
			t.Errorf("strict GCM Seal(key %x) = %x, %v; want %x", e.Key, got, err, want)
		}
		if back, err := g.Open(e.IV, want, e.AuthData); err != nil || !bytes.Equal(back, e.PlainData) {
			t.Errorf("strict GCM Open(key %x) = %x, %v; want %x", e.Key, back, err, e.PlainData)
		}
	}

	b := mustCipher(t, 16, 16)
	nonce, msg, aad := sequence(1, 16), sequence(2, 20), sequence(3, 7)
	g, err := kalyna.NewGCMStrict(b, 100)
	if err != nil {
		t.Fatal(err)
	}
	loose, err := kalyna.NewGCM(b, 13)
	if err != nil {
		t.Fatal(err)
	}
	want, err := loose.Seal(nonce, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	want[len(want)-1] &= 0xf0
	got, err := g.Seal(nonce, msg, aad)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("Seal with a 100-bit tag = %x, %v; want %x", got, err, want)
	}
	if back, err := g.Open(nonce, want, aad); err != nil || !bytes.Equal(back, msg) {
		t.Errorf("Open with a 100-bit tag = %x, %v; want %x", back, err, msg)
	}
	want[len(want)-1] |= 1 // an unused tag bit
	if back, err := g.Open(nonce, want, aad); back != nil || !errors.Is(err, kalyna.ErrAuthentication) {
		t.Errorf("Open with an unused tag bit set = %x, %v; want ErrAuthentication", back, err)
	}

	// 12.1: |O| + |M| ≥ 1; either part alone is fine.
	if got, err := g.Seal(nonce, nil, nil); err == nil {
		t.Errorf("Seal of nothing = %x, want error", got)
	}
	if got, err := g.SealBits(nonce, nil, nil, 0, 0); err == nil {
		t.Errorf("SealBits of nothing = %x, want error", got)
	}
	if got, err := g.Open(nonce, make([]byte, 13), nil); err == nil {
		t.Errorf("Open of nothing = %x, want error", got)
	}
	if _, err := g.Seal(nonce, nil, aad); err != nil {
		t.Errorf("Seal of open data alone: %v", err)
	}
	if _, err := g.Seal(nonce, msg, nil); err != nil {
		t.Errorf("Seal of a message alone: %v", err)
	}
	for _, bits := range []int{0, 63, 129} {
		if _, err := kalyna.NewGCMStrict(b, bits); err == nil {
			t.Errorf("NewGCMStrict(%d bits) error = nil, want error", bits)
		}
	}
}

// 8.2: the message is one bit at least; EncryptBits holds to it.
func TestCFBEmpty(t *testing.T) {
	t.Parallel()
	c, err := kalyna.NewCFB(mustCipher(t, 16, 16), 16)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	if got, err := c.EncryptBits(iv, nil, 0); err == nil {
		t.Errorf("EncryptBits(iv, nil, 0) = %x, want error", got)
	}
	if got, err := c.DecryptBits(iv, nil, 0); err == nil {
		t.Errorf("DecryptBits(iv, nil, 0) = %x, want error", got)
	}
}
