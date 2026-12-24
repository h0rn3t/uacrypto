package kalyna_test

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"slices"
	"testing"

	"github.com/h0rn3t/uacrypto/kalyna"
)

// The non-byte-aligned examples in Annex В of DSTU 7624:2014.
func TestStandardBitStreams(t *testing.T) {
	t.Parallel()
	key, iv := sequence(0, 16), sequence(16, 16)
	slices.Reverse(key)
	slices.Reverse(iv)
	b := newBlock(t, 16, key)
	ctr, err := kalyna.NewCTR(b, iv)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := kalyna.XORKeyStreamBits(ctr, []byte{0x2f, 0x2e, 0x20}, 20)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.3.2", msg, "a7be50")
	ofb := cipher.NewOFB(mustCipher(t, 16, 32), sequence(32, 16)) //nolint:staticcheck // SA1019: DSTU 7624 section 11.
	ct, err := kalyna.XORKeyStreamBits(ofb, append(sequence(48, 19), 0xc0), 154)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.7.3", ct, "68dd0c3a243523bd2971cd2d530e712b2c53be80")
	c, err := kalyna.NewCFBBits(b, 1)
	if err != nil {
		t.Fatal(err)
	}
	msg, err = c.DecryptBits(iv, []byte{0xff, 0x40}, 10)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.4.2", msg, "2c00")
	ct, err = c.EncryptBits(iv, msg, 10)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.4.2 reverse", ct, "ff40")
	c, err = kalyna.NewCFBBits(mustCipher(t, 16, 32), 8)
	if err != nil {
		t.Fatal(err)
	}
	ct, err = c.EncryptBits(sequence(32, 16), sequence(48, 11), 85)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.4.3", ct, "243d9d00a33b204455b3b0")
}

// down returns n bytes counting down from top: top, top-1, ...
func down(top, n int) []byte {
	b := sequence(top-n+1, n)
	slices.Reverse(b)
	return b
}

// The CTR examples В.3.3-В.3.10 of DSTU 7624:2014, whose messages end in a
// partial byte; the standard writes that byte as its leading hex digits.
// The expected values are copied from the page images of the scan. CTR is
// its own inverse, so each example is checked both ways.
func TestStandardBitCTR(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		blockSize int
		key, iv   []byte
		in        []byte
		bitLen    int
		want      string
	}{
		{"В.3.3", 16, sequence(0, 32), sequence(0x20, 16), append(sequence(0x30, 32), 0x40), 259,
			"9fe3921c0d2ec20161d1f80255e37466" + "82b7b42d4c2e4975b6f632421e2e5cfc" + "20"},
		{"В.3.4", 16, down(0x1f, 32), down(0x2f, 16), append(append(down(0x5f, 32), down(0x3f, 8)...), 0x36), 327,
			"87c649400b1ee022f260f5c58a539c56" + "0b8b0c9a4f2c5bfe325b1e35ec752157" + "0fd634d17b45701fc8"},
		{"В.3.5", 32, sequence(0, 32), sequence(0x20, 32), append(sequence(0x40, 80), 0x80), 641,
			"5ee17c749b751c91635bc0cffd0ea12f" + "4078695e9cc460aa28871f8dd3d479f5" +
				"8be1e390cdf34b934c320bd34855092f" + "1fbe52f88546547921ec61ecab4e5e60" +
				"86711ea79ddba33473e93005eecabf6e" + "80"},
		{"В.3.6", 32, down(0x1f, 32), down(0x3f, 32), append(down(0x9f, 80), 0x4c), 646,
			"808dc1c72af9ce35bff38047e9f60f1a" + "5e13744db361d4652c62a5c1d255e33d" +
				"4984ff68cb981a008478ca3f518146a2" + "e27ee0b90f5c2c5d47052741bd7936e0" +
				"b8e592f8928eaa115c94cdb8f845fb4d" + "dc"},
		{"В.3.7", 32, sequence(0, 64), sequence(0x40, 32), append(sequence(0x60, 80), 0xa0), 643,
			"de5d54b8abb189428f5e5ae27554c2df" + "b8353840d11275eafd97841a599b40b8" +
				"c9c2fa992fd0e5398aa8637175873b5b" + "739b302f7d008fdae0750f7f0833fec8" +
				"efd851d8dbb62a93673ce7009fd2d96c" + "40"},
		{"В.3.8", 32, down(0x3f, 64), down(0x5f, 32), append(down(0xbf, 80), 0x68), 645,
			"1a428306b0f9761138ff949ffa5e5303" + "320444f3066cf27cd0bbfacf6eb02c46" +
				"e9b1e06fa25c66838694976f092970c7" + "939277e2bd5fa2afd6332bd4ded260dc" +
				"ad1f43974057d97194dfbb6d6842b999" + "f0"},
		{"В.3.9", 64, sequence(0, 64), sequence(0x40, 64), append(sequence(0x80, 96), 0xc0), 770,
			"62460297673d5007c88fd7f14250d80f" + "102475116f3bb113858debbe8c50eff4" +
				"e2a2bc11b656efc0bf9d4647ba94b502" + "f8af4627313ca3aaeacffc707ca72cd9" +
				"a95b1cce08dc4dd4a8ea0765986103c2" + "1b7c0db0fbb602f279b1a00d5e4ffa18" + "80"},
		{"В.3.10", 64, down(0x3f, 64), down(0x7f, 64), append(down(0xef, 96), 0x8e), 775,
			"7f1794f4f58d160e59807a4b0bd7fdf2" + "0b021b678a0147f0f75b4a4bacfb45df" +
				"84473bfca91a8ece8eb8b7404bf9f4cf" + "2aa7bd212ce53d870af9a4a203740fa9" +
				"292a8084d01a27766f9db149f3400549" + "b150899bf78b6b238edf9ed6a4d47f96" + "de"},
	} {
		xor := func(data []byte) []byte {
			t.Helper()
			ctr, err := kalyna.NewCTR(newBlock(t, tt.blockSize, tt.key), tt.iv)
			if err != nil {
				t.Fatal(err)
			}
			out, err := kalyna.XORKeyStreamBits(ctr, data, tt.bitLen)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		got := xor(tt.in)
		equalHex(t, tt.name, got, tt.want)
		if back := xor(got); !bytes.Equal(back, tt.in) {
			t.Errorf("%s reverse = %x, want %x", tt.name, back, tt.in)
		}
	}
}

// A partial last segment takes the last bits of its keystream block (formula
// (12)). The block here is E(10 11 ... 1f) under the key 00 01 ... 0f, which
// example В.2.6 gives as 81bf1c7d779bac20e1c9ea39b4d2ad06, so zero bits
// encrypt to its tail.
func TestCFBPartialSegmentBits(t *testing.T) {
	t.Parallel()
	c, err := kalyna.NewCFBBits(mustCipher(t, 16, 16), 128)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		bitLen int
		want   string
	}{
		{13, "6830"},   // the low 13 bits of ad06
		{20, "2ad060"}, // the digits 2ad06
	} {
		zeros := make([]byte, (tt.bitLen+7)/8)
		ct, err := c.EncryptBits(sequence(16, 16), zeros, tt.bitLen)
		if err != nil {
			t.Fatal(err)
		}
		equalHex(t, "CFB-128 partial segment", ct, tt.want)
		if back, err := c.DecryptBits(sequence(16, 16), ct, tt.bitLen); err != nil || !bytes.Equal(back, zeros) {
			t.Errorf("DecryptBits(%x, %d bits) = %x, %v; want zeros", ct, tt.bitLen, back, err)
		}
	}
}

func TestStandardBitMAC(t *testing.T) {
	t.Parallel()
	h, err := kalyna.CMACBits(mustCipher(t, 32, 32), sequence(32, 72), 570, 16)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.5.3", h, "ca99cb52ddf2aa392a97159456485aa7")
	h, err = kalyna.CMACBits(mustCipher(t, 32, 64), append(sequence(48, 33), 0x80), 265, 16)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.5.4", h, "b49bc6caae6f177f04bafbef4666cd1e")
}

func TestStandardBitWrap(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 32)
	key := append(sequence(32, 39), 0x40)
	ct, err := kalyna.WrapPaddedBits(b, key, 314)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "В.11.2.3", ct, "37e3eecb91150c6fa04cfd19d6fc57b7168c9fa5c5ed18601c68ee4afd7301f8c8c51d7a0a5cd34f6fab0d8af11845cc1e4b16e0489fda1d76ba4efcfd161f76")
	if got, err := kalyna.UnwrapPaddedBits(b, ct, 314); err != nil || !bytes.Equal(got, key) {
		t.Errorf("В.11.2.4 = %x, %v", got, err)
	}
	if got, err := kalyna.UnwrapPaddedBits(b, ct, 315); !errors.Is(err, kalyna.ErrAuthentication) || got != nil {
		t.Errorf("wrong length = %x, %v", got, err)
	}
}

func TestBitModeBoundaries(t *testing.T) {
	t.Parallel()
	for _, n := range []int{16, 32, 64} {
		b := mustCipher(t, n, n)
		iv := sequence(1, n)
		g, err := kalyna.NewGCM(b, 16)
		if err != nil {
			t.Fatal(err)
		}
		x, err := kalyna.NewXTS(b)
		if err != nil {
			t.Fatal(err)
		}
		c, err := kalyna.NewCFBBits(b, n*8)
		if err != nil {
			t.Fatal(err)
		}
		for _, bits := range []int{8*n + 1, 12 * n, 16*n - 1, 16 * n, 16*n + 7} {
			msg := sequence(0, (bits+7)/8)
			if r := bits % 8; r != 0 {
				msg[len(msg)-1] &= 0xff << (8 - r)
			}
			for _, m := range []struct {
				name       string
				seal, open func([]byte, []byte, int) ([]byte, error)
			}{{"XTS", x.EncryptBits, x.DecryptBits}, {"CFB", c.EncryptBits, c.DecryptBits}} {
				ct, err := m.seal(iv, msg, bits)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := m.open(iv, ct, bits); err != nil || !bytes.Equal(got, msg) {
					t.Errorf("%s block %d bits %d: got %x, %v", m.name, n, bits, got, err)
				}
			}
			ct, err := g.SealBits(iv, msg, msg, bits, bits)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := g.OpenBits(iv, ct, msg, bits, bits); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("GCM block %d bits %d: got %x, %v", n, bits, got, err)
			}
			if bits%8 != 0 {
				ct[len(msg)-1] |= 1
				if got, err := g.OpenBits(iv, ct, msg, bits, bits); !errors.Is(err, kalyna.ErrAuthentication) || got != nil {
					t.Errorf("nonzero unused bits: %x, %v", got, err)
				}
			}
			tag, err := kalyna.GMACBits(b, msg, bits, 16)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := g.SealBits(iv, nil, msg, 0, bits); err != nil || !bytes.Equal(got, tag) {
				t.Errorf("GMAC block %d bits %d: got %x, %v", n, bits, got, err)
			}
			wrapped, err := kalyna.WrapPaddedBits(b, msg, bits)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := kalyna.UnwrapPaddedBits(b, wrapped, bits); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("KW-p block %d bits %d: got %x, %v", n, bits, got, err)
			}
			if bits%8 == 0 {
				if want, err := kalyna.WrapPadded(b, msg); err != nil || !bytes.Equal(want, wrapped) {
					t.Errorf("KW-p byte parity: %x, %v", want, err)
				}
				if want, err := g.Seal(iv, msg, msg); err != nil || !bytes.Equal(want, ct) {
					t.Errorf("GCM byte parity: %x, %v", want, err)
				}
			}
		}
	}
}

func TestBitModeParameters(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 16)
	for _, bits := range []int{-1, 0, 9, 17} {
		if got, err := kalyna.CMACBits(b, []byte{1}, bits, 8); err == nil || got != nil {
			t.Errorf("CMACBits(%d): %x, %v", bits, got, err)
		}
	}
	for _, q := range []int{0, 2, 16, 256} {
		if _, err := kalyna.NewCFBBits(b, q); err == nil {
			t.Errorf("accepted q=%d", q)
		}
	}
}

func TestCCMLengthFields(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 16)
	nonce := sequence(0, 16)
	for _, nb := range []int{1, 2, 3, 5, 7, 14} {
		c, err := kalyna.NewCCM(b, nb, 8)
		if err != nil {
			t.Fatal(err)
		}
		pt := sequence(1, 255)
		aad := sequence(2, 255)
		ct, err := c.Seal(nonce, pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.Open(nonce, ct, aad); err != nil || !bytes.Equal(got, pt) {
			t.Errorf("Nb %d: %x, %v", nb, got, err)
		}
	}
	c, err := kalyna.NewCCM(b, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, sizes := range [][2]int{{0, 1}, {1, 256}, {256, 1}} {
		if got, err := c.Seal(nonce, make([]byte, sizes[0]), make([]byte, sizes[1])); err == nil || got != nil {
			t.Errorf("invalid lengths %v: %x, %v", sizes, got, err)
		}
	}
	for _, nb := range []int{15, 16, 17} {
		if _, err := kalyna.NewCCM(b, nb, 8); err == nil {
			t.Errorf("accepted Nb=%d", nb)
		}
	}
}

// For E(x) = x XOR 1, H = E(0) = 1 and every field product by H
// is the identity. This makes the padding and the two length fields
// directly observable in the tag independently of OpenBits.
type unitHashBlock struct{}

func (unitHashBlock) BlockSize() int { return 16 }
func (unitHashBlock) Encrypt(dst, src []byte) {
	copy(dst[:16], src[:16])
	dst[0] ^= 1
}
func (b unitHashBlock) Decrypt(dst, src []byte) { b.Encrypt(dst, src) }

func TestGCMBitLengths(t *testing.T) {
	t.Parallel()
	g, err := kalyna.NewGCM(unitHashBlock{}, 16)
	if err != nil {
		t.Fatal(err)
	}
	// AAD 101 -> b0. The first five keystream bits are zero, so
	// ciphertext 11001 -> cc after padding. b0 XOR cc XOR 3 XOR 1 = 7e.
	got, err := g.SealBits(make([]byte, 16), []byte{0xcf}, []byte{0xbf}, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "GCM bit lengths", got, "c87e000000000000000500000000000000")
	if pt, err := g.OpenBits(make([]byte, 16), got, []byte{0xa0}, 5, 4); pt != nil || !errors.Is(err, kalyna.ErrAuthentication) {
		t.Errorf("modified AAD length: %x, %v", pt, err)
	}
}

// With E(x) = x XOR 1 the XTS tweak cancels, C = P XOR 01 00..., which leaves
// the bit-level stealing in sight. P0 = 10 11 ... 1f, then the 12 bits ab c.
// CC = E(P0) = 11 11 12 ... 1f; the stolen block is ab c || bits 12.. of CC =
// ab c1 12 ... 1f, encrypted to aa c1 12 ... 1f; the last 12 bits are the
// first 12 bits of CC, 11 1.
func TestXTSBitStealing(t *testing.T) {
	t.Parallel()
	x, err := kalyna.NewXTS(unitHashBlock{})
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	pt := append(sequence(0x10, 16), 0xab, 0xc0)
	got, err := x.EncryptBits(iv, pt, 140)
	if err != nil {
		t.Fatal(err)
	}
	equalHex(t, "XTS bit stealing", got, "aac1"+"12131415161718191a1b1c1d1e1f"+"1110")
	if back, err := x.DecryptBits(iv, got, 140); err != nil || !bytes.Equal(back, pt) {
		t.Errorf("DecryptBits(%x) = %x, %v; want %x", got, back, err, pt)
	}
}

func TestPaddedKeyValidation(t *testing.T) {
	t.Parallel()
	b := mustCipher(t, 16, 16)
	// A valid KW checksum alone does not establish a valid KW-p trailer.
	body := make([]byte, 48)
	copy(body, sequence(1, 24))
	body[24], body[32] = 0xc0, 0x80
	for _, i := range []int{24, 31, 32, 47} {
		body[i] ^= 1
		ct, err := kalyna.WrapKW(b, body)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := kalyna.UnwrapPadded(b, ct); got != nil || !errors.Is(err, kalyna.ErrAuthentication) {
			t.Errorf("changed trailer byte %d: %x, %v", i, got, err)
		}
		body[i] ^= 1
	}
}
