package gost28147

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// macData and its 32-bit MAC 7e4a9667 are the cryptonite vector of TestMAC;
// N1 read little-endian is 0x67964a7e.
const (
	macData = "d1ce841aa50de523b0ab76646f0d1ee8ae02aa0c4e8eafb3"
	macN1   = 0x67964a7e
)

func TestMACBitsLengths(t *testing.T) {
	key, sbox := mustHex(t, modeKey), GOST34311ExampleSbox()
	msg := mustHex(t, macData)
	tests := []struct {
		macBits int
		want    string
	}{
		{1, "00"},        // 0x67964a7e >> 31
		{4, "06"},        // >> 28
		{8, "67"},        // the last byte of 7e4a9667
		{12, "7906"},     // 0x679, little-endian
		{24, "4a9667"},   // the last three bytes
		{31, "3f25cb33"}, // 0x33cb253f, little-endian
		{32, "7e4a9667"}, // the whole MAC
	}
	for _, tt := range tests {
		got, err := MACBits(key, sbox, msg, 8*len(msg), tt.macBits)
		if err != nil || hex.EncodeToString(got) != tt.want {
			t.Errorf("MACBits(%x, %d-bit MAC) = %x, %v; want %s", msg, tt.macBits, got, err, tt.want)
		}
	}
	for l := 1; l <= 32; l++ {
		got, err := MAC9311(key, sbox, msg, l)
		if err != nil {
			t.Fatalf("MAC9311(%d-bit MAC) error = %v", l, err)
		}
		want := binary.LittleEndian.AppendUint32(nil, macN1>>(32-l))[:(l+7)/8]
		if !bytes.Equal(got, want) {
			t.Errorf("MAC9311(%x, %d-bit MAC) = %x, want %x: the high %d bits of N1", msg, l, got, want, l)
		}
	}
}

// Scheme Б.10 needs a second block: a message of 64 bits or less has no MAC.
func TestMACBitsRejects(t *testing.T) {
	key, sbox := mustHex(t, modeKey), GOST34311ExampleSbox()
	for _, n := range []int{-1, 0, 1, 7, 8, 9, 63, 64} {
		if _, err := MACBits(key, sbox, make([]byte, max(n+7, 0)/8), n, 32); err == nil {
			t.Errorf("MACBits(%d-bit message) error = nil, want an error", n)
		}
	}
	for _, l := range []int{-1, 0, 33, 64} {
		if _, err := MACBits(key, sbox, make([]byte, 9), 72, l); err == nil {
			t.Errorf("MACBits(%d-bit MAC) error = nil, want an error", l)
		}
	}
	for _, size := range []int{8, 10} {
		if _, err := MACBits(key, sbox, make([]byte, size), 65, 32); err == nil {
			t.Errorf("MACBits(65 bits in %d bytes) error = nil, want an error", size)
		}
	}
	if _, err := MACBits(key[:31], sbox, make([]byte, 9), 72, 32); err == nil {
		t.Error("MACBits(31-byte key) error = nil, want an error")
	}
	if _, err := MAC9311(key, sbox, make([]byte, 8), 32); err == nil {
		t.Error("MAC9311(one block) error = nil, want an error")
	}
}

// Bit i of an n-bit message is bit i%8 of byte i/8: bit 1 of the standard is
// the least significant bit of the first byte. The partial last block is
// padded with zero bits, so the MAC is the byte MAC (NewMAC, checked against
// cryptonite and jkurwa) of the message with its unused bits cleared, and
// what the unused bits held does not matter.
func TestMACBitsPadding(t *testing.T) {
	key, sbox := mustHex(t, modeKey), GOST34311ExampleSbox()
	for _, n := range []int{65, 71, 72, 73, 127, 128, 129, 191, 192} {
		msg := sequence((n + 7) / 8)
		msg[len(msg)-1] |= 0x80 // an unused bit when n%8 != 0

		cleared := bytes.Clone(msg)
		if n%8 != 0 {
			cleared[len(cleared)-1] &= byte(1)<<(n%8) - 1
		}
		h, err := NewMAC(key, sbox, 4)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(cleared)
		want := h.Sum(nil)

		got, err := MACBits(key, sbox, msg, n, 32)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("MACBits(%x, %d bits) = %x, %v; want %x, the byte MAC of %x", msg, n, got, err, want, cleared)
		}
	}
}

func TestVerifyMAC9311(t *testing.T) {
	key, sbox := mustHex(t, modeKey), GOST34311ExampleSbox()
	msg := mustHex(t, macData)
	for _, tt := range []struct {
		mac     string
		macBits int
	}{{"7e4a9667", 32}, {"7906", 12}} {
		if err := VerifyMAC9311(key, sbox, msg, 8*len(msg), mustHex(t, tt.mac), tt.macBits); err != nil {
			t.Errorf("VerifyMAC9311(%d-bit MAC %s) = %v, want nil", tt.macBits, tt.mac, err)
		}
	}

	otherKey := bytes.Clone(key)
	otherKey[0] ^= 1
	flipped := bytes.Clone(msg)
	flipped[len(flipped)-1] ^= 0x80
	tests := []struct {
		name    string
		key     []byte
		msg     []byte
		mac     string
		macBits int
	}{
		{"flipped MAC bit", key, msg, "7e4a9666", 32},
		{"flipped message bit", key, flipped, "7e4a9667", 32},
		{"other key", otherKey, msg, "7e4a9667", 32},
		{"set unused MAC bit", key, msg, "7916", 12},
		{"short MAC", key, msg, "4a9667", 32},
	}
	for _, tt := range tests {
		err := VerifyMAC9311(tt.key, sbox, tt.msg, 8*len(tt.msg), mustHex(t, tt.mac), tt.macBits)
		if !errors.Is(err, ErrMACMismatch) {
			t.Errorf("VerifyMAC9311(%s) = %v, want ErrMACMismatch", tt.name, err)
		}
	}
	err := VerifyMAC9311(key, sbox, msg[:8], 64, mustHex(t, "7e4a9667"), 32)
	if err == nil || errors.Is(err, ErrMACMismatch) {
		t.Errorf("VerifyMAC9311(one block) = %v, want a length error", err)
	}
}

// The keystreams are the cryptonite vectors of TestCTR and TestCFB: n bits of
// output are the leading n bits of the byte output, the unused bits zero.
func TestXORKeyStreamBits(t *testing.T) {
	in := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718")
	newCTR := func() cipher.Stream {
		s, err := NewCTR(exampleCipher(t, modeKey), mustHex(t, modeIV))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	modes := []struct {
		name     string
		want     string
		enc, dec func() cipher.Stream
	}{
		{"CTR", "da21005efbea34aa48d17ebf1c4f52a18eca42d3ff4b46f4", newCTR, newCTR},
		{"CFB", "d1ce841aa50de523b0ab76646f0d1ee8ae02aa0c4e8eafb3",
			func() cipher.Stream {
				return cipher.NewCFBEncrypter(exampleCipher(t, modeKey), mustHex(t, modeIV)) //nolint:staticcheck // SA1019: the mode DSTU 9311 defines
			},
			func() cipher.Stream {
				return cipher.NewCFBDecrypter(exampleCipher(t, modeKey), mustHex(t, modeIV)) //nolint:staticcheck // SA1019: the mode DSTU 9311 defines
			}},
	}
	for _, m := range modes {
		full := mustHex(t, m.want)
		for _, n := range []int{0, 1, 7, 8, 9, 63, 64, 65, 127, 128, 129, 191, 192} {
			size := (n + 7) / 8
			want, src, plain := bytes.Clone(full[:size]), bytes.Clone(in[:size]), bytes.Clone(in[:size])
			if n%8 != 0 {
				want[size-1] &= byte(1)<<(n%8) - 1
				plain[size-1] &= byte(1)<<(n%8) - 1
				src[size-1] |= 0x80 // an unused bit: ignored
			}
			for _, cut := range []int{0, size / 2} { // all at once, or whole bytes first
				s := m.enc()
				got := bytes.Repeat([]byte{0xee}, size)
				s.XORKeyStream(got[:cut], src[:cut])
				XORKeyStreamBits(s, got[cut:], src[cut:], n-8*cut)
				if !bytes.Equal(got, want) {
					t.Errorf("%s encrypt %d bits, %d bytes first = %x, want %x", m.name, n, cut, got, want)
				}
			}
			back := make([]byte, size)
			XORKeyStreamBits(m.dec(), back, want, n)
			if !bytes.Equal(back, plain) {
				t.Errorf("%s decrypt %d bits of %x = %x, want %x", m.name, n, want, back, plain)
			}
		}
	}

	s := newCTR()
	for name, call := range map[string]func(){
		"negative bits": func() { XORKeyStreamBits(s, make([]byte, 1), nil, -1) },
		"long src":      func() { XORKeyStreamBits(s, make([]byte, 2), make([]byte, 2), 8) },
		"short src":     func() { XORKeyStreamBits(s, make([]byte, 2), make([]byte, 1), 9) },
		"short dst":     func() { XORKeyStreamBits(s, make([]byte, 1), make([]byte, 2), 9) },
	} {
		if !panics(call) {
			t.Errorf("XORKeyStreamBits(%s) did not panic", name)
		}
	}
}

func TestEncryptWithMAC(t *testing.T) {
	key, sbox, iv := mustHex(t, modeKey), GOST34311ExampleSbox(), mustHex(t, modeIV)
	in := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718")
	data := mustHex(t, macData)
	tests := []struct {
		name       string
		mode       Mode
		header, pt []byte
		wantCT     string // the cryptonite ciphertext of TestCTR or TestCFB, if any
		wantMAC    string // the cryptonite MAC of header and plaintext, if any
	}{
		{name: "CTR", mode: CTR, pt: in, wantCT: "da21005efbea34aa48d17ebf1c4f52a18eca42d3ff4b46f4"},
		{name: "CFB", mode: CFB, pt: in, wantCT: "d1ce841aa50de523b0ab76646f0d1ee8ae02aa0c4e8eafb3"},
		{name: "header and plaintext", mode: CTR, header: data[:5], pt: data[5:], wantMAC: "7e4a9667"},
		{name: "plaintext", mode: CFB, pt: data, wantMAC: "7e4a9667"},
		{name: "header only", mode: CFB, header: data, wantMAC: "7e4a9667"},
	}
	for _, tt := range tests {
		ct, mac, err := EncryptWithMAC(key, sbox, tt.mode, iv, tt.header, tt.pt, 32)
		if err != nil {
			t.Fatalf("EncryptWithMAC(%s) error = %v", tt.name, err)
		}
		if tt.wantCT != "" && hex.EncodeToString(ct) != tt.wantCT {
			t.Errorf("EncryptWithMAC(%s) ciphertext = %x, want %s", tt.name, ct, tt.wantCT)
		}
		if tt.wantMAC != "" && hex.EncodeToString(mac) != tt.wantMAC {
			t.Errorf("EncryptWithMAC(%s) MAC = %x, want %s", tt.name, mac, tt.wantMAC)
		}
		pt, err := DecryptWithMAC(key, sbox, tt.mode, iv, tt.header, ct, mac, 32)
		if err != nil || !bytes.Equal(pt, tt.pt) {
			t.Errorf("DecryptWithMAC(%s) = %x, %v; want %x", tt.name, pt, err, tt.pt)
		}
	}
}

// A failed check returns no plaintext.
func TestDecryptWithMACRejects(t *testing.T) {
	key, sbox, iv := mustHex(t, modeKey), GOST34311ExampleSbox(), mustHex(t, modeIV)
	header := []byte("hdr")
	pt := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718")
	flip := func(b []byte, i int) []byte {
		b = bytes.Clone(b)
		b[i] ^= 1
		return b
	}
	for _, mode := range []Mode{CTR, CFB} {
		ct, mac, err := EncryptWithMAC(key, sbox, mode, iv, header, pt, 20)
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			name                     string
			key, iv, header, ct, mac []byte
		}{
			{"ciphertext", key, iv, header, flip(ct, len(ct)-1), mac},
			{"MAC", key, iv, header, ct, flip(mac, 0)},
			{"header", key, iv, flip(header, 0), ct, mac},
			{"key", flip(key, 31), iv, header, ct, mac},
			{"IV", key, flip(iv, 0), header, ct, mac},
		}
		for _, tt := range tests {
			got, err := DecryptWithMAC(tt.key, sbox, mode, tt.iv, tt.header, tt.ct, tt.mac, 20)
			if !errors.Is(err, ErrMACMismatch) || got != nil {
				t.Errorf("mode %d, changed %s: DecryptWithMAC = %x, %v; want nil, ErrMACMismatch", mode, tt.name, got, err)
			}
		}
	}

	for name, call := range map[string]func() error{
		"one block":      func() error { _, _, err := EncryptWithMAC(key, sbox, CTR, iv, nil, pt[:8], 32); return err },
		"33-bit MAC":     func() error { _, _, err := EncryptWithMAC(key, sbox, CTR, iv, nil, pt, 33); return err },
		"mode 0":         func() error { _, _, err := EncryptWithMAC(key, sbox, 0, iv, nil, pt, 32); return err },
		"CFB 7-byte IV":  func() error { _, _, err := EncryptWithMAC(key, sbox, CFB, iv[:7], nil, pt, 32); return err },
		"decrypt mode 3": func() error { _, err := DecryptWithMAC(key, sbox, 3, iv, nil, pt, pt[:4], 32); return err },
		"decrypt short":  func() error { _, err := DecryptWithMAC(key, sbox, CTR, iv, nil, pt[:8], pt[:4], 32); return err },
	} {
		if err := call(); err == nil || errors.Is(err, ErrMACMismatch) {
			t.Errorf("%s: error = %v, want a parameter error", name, err)
		}
	}
}
