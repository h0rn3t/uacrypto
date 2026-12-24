package kalyna_test

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/h0rn3t/uacrypto/kalyna"
)

// example is one example of DSTU 7624:2014 as the certified cryptonite library
// tests it (src/cryptoniteAtest/c/atest_dstu7624.c, BSD-2-Clause, see
// THIRD_PARTY_NOTICES.md), extracted to testdata/dstu7624.json. Each table
// uses the fields its mode needs.
type example struct {
	Key       hexBytes `json:"key"`
	IV        hexBytes `json:"iv"`
	Data      hexBytes `json:"data"`
	Want      hexBytes `json:"exp"`
	AuthData  hexBytes `json:"auth_data"`
	PlainData hexBytes `json:"plain_data"`
	WantCip   hexBytes `json:"exp_cip"`
	WantTag   hexBytes `json:"exp_h"`
	Q         int      `json:"q"`
	Nb        int      `json:"Nb"`
	BlockSize int      `json:"block_size"`
}

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

func examples(t *testing.T, table string) []example {
	t.Helper()
	raw, err := os.ReadFile("testdata/dstu7624.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string][]example
	if err := json.Unmarshal(raw, &all, json.MatchCaseInsensitiveNames(false)); err != nil {
		t.Fatalf("testdata/dstu7624.json: %v", err)
	}
	if len(all[table]) == 0 {
		t.Fatalf("testdata/dstu7624.json has no %s", table)
	}
	return all[table]
}

// newBlock returns Kalyna with a block of blockSize bytes under key.
func newBlock(t *testing.T, blockSize int, key []byte) cipher.Block {
	t.Helper()
	newCipher := map[int]func([]byte) (cipher.Block, error){
		16: kalyna.NewCipher128,
		32: kalyna.NewCipher256,
		64: kalyna.NewCipher512,
	}[blockSize]
	if newCipher == nil {
		t.Fatalf("block size %d", blockSize)
	}
	b, err := newCipher(key)
	if err != nil {
		t.Fatalf("Kalyna-%d key of %d bytes: %v", blockSize*8, len(key), err)
	}
	return b
}

func TestStandardECB(t *testing.T) {
	for _, e := range examples(t, "enc_ecb_data") {
		b := newBlock(t, len(e.Data), e.Key)
		got := make([]byte, len(e.Data))
		b.Encrypt(got, e.Data)
		if !bytes.Equal(got, e.Want) {
			t.Errorf("Encrypt(key %x, %x) = %x, want %x", e.Key, e.Data, got, e.Want)
		}
	}
}

func TestStandardCTR(t *testing.T) {
	for _, e := range examples(t, "ctr_data") {
		for _, tt := range []struct{ in, want []byte }{{e.Data, e.Want}, {e.Want, e.Data}} {
			s, err := kalyna.NewCTR(newBlock(t, len(e.IV), e.Key), e.IV)
			if err != nil {
				t.Fatalf("NewCTR(key %x, iv %x): %v", e.Key, e.IV, err)
			}
			got := make([]byte, len(tt.in))
			s.XORKeyStream(got, tt.in)
			if !bytes.Equal(got, tt.want) {
				t.Errorf("CTR(key %x, iv %x, %x) = %x, want %x", e.Key, e.IV, tt.in, got, tt.want)
			}
		}
	}
}

// DSTU 7624 OFB is the OFB of crypto/cipher over a Kalyna block.
func TestStandardOFB(t *testing.T) {
	for _, e := range examples(t, "ofb_data") {
		got := make([]byte, len(e.Data))
		cipher.NewOFB(newBlock(t, len(e.IV), e.Key), e.IV).XORKeyStream(got, e.Data) //nolint:staticcheck // SA1019: the mode DSTU 7624 defines
		if !bytes.Equal(got, e.Want) {
			t.Errorf("OFB(key %x, iv %x, %x) = %x, want %x", e.Key, e.IV, e.Data, got, e.Want)
		}
	}
}

// DSTU 7624 CBC is the CBC of crypto/cipher over a Kalyna block. The examples
// pad a partial last block as ISO/IEC 7816-4 does: 80 00...
func TestStandardCBC(t *testing.T) {
	for _, e := range examples(t, "cbc_data") {
		b := newBlock(t, len(e.IV), e.Key)
		plain := bytes.Clone(e.Data)
		if len(plain)%len(e.IV) != 0 {
			plain = append(plain, 0x80)
			plain = append(plain, make([]byte, (len(e.IV)-len(plain)%len(e.IV))%len(e.IV))...)
		}
		got := make([]byte, len(plain))
		cipher.NewCBCEncrypter(b, e.IV).CryptBlocks(got, plain)
		if !bytes.Equal(got, e.Want) {
			t.Errorf("CBC encrypt(key %x, iv %x, %x) = %x, want %x", e.Key, e.IV, plain, got, e.Want)
		}
		back := make([]byte, len(e.Want))
		cipher.NewCBCDecrypter(b, e.IV).CryptBlocks(back, e.Want)
		if !bytes.Equal(back, plain) {
			t.Errorf("CBC decrypt(key %x, iv %x, %x) = %x, want %x", e.Key, e.IV, e.Want, back, plain)
		}
	}
}

func TestStandardCFB(t *testing.T) {
	for _, e := range examples(t, "cfb_data") {
		c, err := kalyna.NewCFB(newBlock(t, len(e.IV), e.Key), e.Q)
		if err != nil {
			t.Fatalf("NewCFB(key %x, segment %d): %v", e.Key, e.Q, err)
		}
		got, err := c.Encrypt(e.IV, e.Data)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("CFB-%d Encrypt(key %x, iv %x, %x) = %x, %v; want %x", e.Q*8, e.Key, e.IV, e.Data, got, err, e.Want)
		}
		back, err := c.Decrypt(e.IV, e.Want)
		if err != nil || !bytes.Equal(back, e.Data) {
			t.Errorf("CFB-%d Decrypt(key %x, iv %x, %x) = %x, %v; want %x", e.Q*8, e.Key, e.IV, e.Want, back, err, e.Data)
		}
	}
}

func TestStandardCMAC(t *testing.T) {
	for _, e := range examples(t, "cmac_data") {
		got, err := kalyna.CMAC(newBlock(t, e.BlockSize, e.Key), e.Data, e.Q)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("CMAC(key %x, %d bytes, %d) = %x, %v; want %x", e.Key, len(e.Data), e.Q, got, err, e.Want)
		}
	}
}

// The 256/256 vector of cryptonite's unit tests (utest_dstu7624.c) over 48
// bytes, which ends in a partial block; IIT gives the same MAC.
func TestCMACPartialBlock(t *testing.T) {
	key := append(sequence(0, 16), sequence(0, 16)...)
	got, err := kalyna.CMAC(newBlock(t, 32, key), sequence(0x20, 48), 16)
	if want := "5df20d04735bab6d5351082da6ad8d41"; err != nil || hex.EncodeToString(got) != want {
		t.Errorf("CMAC(key %x, %d bytes, 16) = %x, %v; want %s", key, 48, got, err, want)
	}
}

func TestStandardGMAC(t *testing.T) {
	for _, e := range examples(t, "gmac_data") {
		got, err := kalyna.GMAC(newBlock(t, e.BlockSize, e.Key), e.Data, e.Q)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("GMAC(key %x, %d bytes, %d) = %x, %v; want %x", e.Key, len(e.Data), e.Q, got, err, e.Want)
		}
	}
}

func TestStandardXTS(t *testing.T) {
	for _, e := range examples(t, "xts_data") {
		x, err := kalyna.NewXTS(newBlock(t, len(e.IV), e.Key))
		if err != nil {
			t.Fatal(err)
		}
		got, err := x.Encrypt(e.IV, e.Data)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("XTS Encrypt(key %x, iv %x, %d bytes) = %x, %v; want %x", e.Key, e.IV, len(e.Data), got, err, e.Want)
		}
		back, err := x.Decrypt(e.IV, e.Want)
		if err != nil || !bytes.Equal(back, e.Data) {
			t.Errorf("XTS Decrypt(key %x, iv %x, %d bytes) = %x, %v; want %x", e.Key, e.IV, len(e.Want), back, err, e.Data)
		}
	}
}

// The examples wrap a key of whole blocks as KW and any other key as KW-p.
func TestStandardWrap(t *testing.T) {
	for _, e := range examples(t, "kw_data") {
		b := newBlock(t, e.BlockSize, e.Key)
		wrap, unwrap := kalyna.WrapKW, kalyna.UnwrapKW
		if len(e.Data)%e.BlockSize != 0 {
			wrap, unwrap = kalyna.WrapPadded, kalyna.UnwrapPadded
		}
		got, err := wrap(b, e.Data)
		if err != nil || !bytes.Equal(got, e.Want) {
			t.Errorf("WrapKW(key %x, %d bytes) = %x, %v; want %x", e.Key, len(e.Data), got, err, e.Want)
		}
		back, err := unwrap(b, e.Want)
		if err != nil || !bytes.Equal(back, e.Data) {
			t.Errorf("UnwrapKW(key %x, %x) = %x, %v; want %x", e.Key, e.Want, back, err, e.Data)
		}
	}
}

// The examples give Nb in bits and the ciphertext with the tag appended.
func TestStandardCCM(t *testing.T) {
	for _, e := range examples(t, "ccm_data") {
		c, err := kalyna.NewCCM(newBlock(t, len(e.IV), e.Key), e.Nb/8, e.Q)
		if err != nil {
			t.Fatalf("NewCCM(Nb %d, tag %d): %v", e.Nb/8, e.Q, err)
		}
		got, err := c.Seal(e.IV, e.PlainData, e.AuthData)
		if err != nil || !bytes.Equal(got, e.WantCip) {
			t.Errorf("CCM Seal(key %x, %d bytes, %d bytes AAD) = %x, %v; want %x", e.Key, len(e.PlainData), len(e.AuthData), got, err, e.WantCip)
		}
		back, err := c.Open(e.IV, e.WantCip, e.AuthData)
		if err != nil || !bytes.Equal(back, e.PlainData) {
			t.Errorf("CCM Open(key %x, %x) = %x, %v; want %x", e.Key, e.WantCip, back, err, e.PlainData)
		}
	}
}

// The examples give the tag apart from the ciphertext, in exp_h.
func TestStandardGCM(t *testing.T) {
	for _, e := range examples(t, "gcm_data") {
		g, err := kalyna.NewGCM(newBlock(t, len(e.IV), e.Key), e.Q)
		if err != nil {
			t.Fatalf("NewGCM(tag %d): %v", e.Q, err)
		}
		want := append(bytes.Clone(e.WantCip), e.WantTag...)
		got, err := g.Seal(e.IV, e.PlainData, e.AuthData)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("GCM Seal(key %x, %d bytes, %d bytes AAD) = %x, %v; want %x", e.Key, len(e.PlainData), len(e.AuthData), got, err, want)
		}
		back, err := g.Open(e.IV, want, e.AuthData)
		if err != nil || !bytes.Equal(back, e.PlainData) {
			t.Errorf("GCM Open(key %x, %x) = %x, %v; want %x", e.Key, want, back, err, e.PlainData)
		}
	}
}

// TestUAPKIModes checks the cases the examples of the standard leave out
// (partial blocks in GCM and CCM, CCM without associated data, the counter
// carry out of the low half, a KW-p key whose length ends a block, CCM tags of
// 8 and 48 bytes, CCM lengths above 255) against
// testdata/uapki_modes.txt, written by parity/uapki/kalyna_modes.c with the
// certified UAPKI at commit db2da76 (UAPKI_REV of parity/Makefile) on
// 2026-12-24. The key of every line is 00 01 02 ... kwp lines are KW-p
// as 15.4 pads the key; kwp-uapki lines are what UAPKI, and uacrypto up to
// v0.0.17, write for the same key, which UnwrapPadded reads too.
func TestUAPKIModes(t *testing.T) {
	raw, err := os.ReadFile("testdata/uapki_modes.txt")
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) < 3 {
			t.Fatalf("incomplete vector %q", line)
		}
		counts[f[0]]++
		num := func(i int) int {
			n, err := strconv.Atoi(f[i])
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			return n
		}
		data := func(i int) []byte {
			if f[i] == "-" {
				return nil
			}
			b, err := hex.DecodeString(f[i])
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			return b
		}
		b := newBlock(t, num(1), sequence(0, num(2)))
		switch f[0] {
		case "gcm":
			nonce, aad, pt, want := data(4), data(5), data(6), data(7)
			g, err := kalyna.NewGCM(b, num(3))
			if err != nil {
				t.Fatal(err)
			}
			got, err := g.Seal(nonce, pt, aad)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("GCM-%d/%d Seal(nonce %x, %d bytes, %d bytes AAD) = %x, %v; want %x", 8*num(1), 8*num(2), nonce, len(pt), len(aad), got, err, want)
			}
			if back, err := g.Open(nonce, want, aad); err != nil || !bytes.Equal(back, pt) {
				t.Errorf("GCM-%d/%d Open(nonce %x, %x) = %x, %v; want %x", 8*num(1), 8*num(2), nonce, want, back, err, pt)
			}
			// GCM encrypts with the counter mode of NewCTR.
			s, err := kalyna.NewCTR(b, nonce)
			if err != nil {
				t.Fatal(err)
			}
			ct := make([]byte, len(pt))
			s.XORKeyStream(ct, pt)
			if !bytes.Equal(ct, want[:len(pt)]) {
				t.Errorf("CTR-%d/%d(iv %x, %d bytes) = %x, want %x", 8*num(1), 8*num(2), nonce, len(pt), ct, want[:len(pt)])
			}
		case "ccm":
			nonce, aad, pt, want := data(5), data(6), data(7), data(8)
			c, err := kalyna.NewCCM(b, num(3), num(4))
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Seal(nonce, pt, aad)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("CCM-%d/%d Seal(Nb %d, %d bytes, %d bytes AAD) = %x, %v; want %x", 8*num(1), 8*num(2), num(3), len(pt), len(aad), got, err, want)
			}
			if back, err := c.Open(nonce, want, aad); err != nil || !bytes.Equal(back, pt) {
				t.Errorf("CCM-%d/%d Open(Nb %d, %x) = %x, %v; want %x", 8*num(1), 8*num(2), num(3), want, back, err, pt)
			}
		case "kw", "kwp":
			wrap, unwrap := kalyna.WrapKW, kalyna.UnwrapKW
			if f[0] == "kwp" {
				wrap, unwrap = kalyna.WrapPadded, kalyna.UnwrapPadded
			}
			key, want := data(3), data(4)
			got, err := wrap(b, key)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s-%d/%d wrap(%d bytes) = %x, %v; want %x", f[0], 8*num(1), 8*num(2), len(key), got, err, want)
			}
			if back, err := unwrap(b, want); err != nil || !bytes.Equal(back, key) {
				t.Errorf("%s-%d/%d unwrap(%x) = %x, %v; want %x", f[0], 8*num(1), 8*num(2), want, back, err, key)
			}
		case "kwp-uapki":
			checkNativeKW(t, b, data(3), data(4))
		default:
			t.Fatalf("unknown line %q", line)
		}
	}
	for mode, want := range map[string]int{"gcm": 25, "ccm": 28, "kw": 15, "kwp": 15, "kwp-uapki": 15} {
		if counts[mode] != want {
			t.Errorf("%s: got %d vectors, want %d", mode, counts[mode], want)
		}
	}
}

// From 21 blocks on, KW takes more than 255 steps, and the counter of formula
// (30) its second byte. UAPKI and cryptonite keep one byte there, so the
// expected value is the SHA-256 of what @li0ard/dstu 0.2.0 gives.
func TestWrapKWLongCounter(t *testing.T) {
	b, key := newBlock(t, 16, sequence(0, 16)), sequence(30, 21*16)
	wrapped, err := kalyna.WrapKW(b, key)
	if err != nil {
		t.Fatal(err)
	}
	want := "5ec6d226ba1b80dc73e22d182b27e61f3f339eeba258c13a6919dd1b7c3310b4"
	if sum := sha256.Sum256(wrapped); hex.EncodeToString(sum[:]) != want {
		t.Errorf("SHA-256 of WrapKW(%d bytes) = %x, want %s", len(key), sum, want)
	}
	if back, err := kalyna.UnwrapKW(b, wrapped); err != nil || !bytes.Equal(back, key) {
		t.Errorf("UnwrapKW(%d bytes) = %x, %v; want %x", len(wrapped), back, err, key)
	}
}

func checkNativeKW(t *testing.T, b cipher.Block, key, wrapped []byte) {
	t.Helper()
	// Native UAPKI omits a full padding block only at this boundary.
	canonical, err := kalyna.WrapPadded(b, key)
	if err != nil {
		t.Fatal(err)
	}
	n := b.BlockSize()
	if len(key)%n == n/2 {
		if len(canonical) != len(wrapped)+n {
			t.Errorf("KW-p: got %d bytes, want %d", len(canonical), len(wrapped)+n)
		}
	} else if !bytes.Equal(canonical, wrapped) {
		t.Errorf("KW-p: got %x, want native UAPKI %x", canonical, wrapped)
	}
	if back, err := kalyna.UnwrapPadded(b, wrapped); err != nil || !bytes.Equal(back, key) {
		t.Errorf("KW-p-%d (%d bytes) UnwrapPadded(UAPKI %x) = %x, %v; want %x", 8*b.BlockSize(), len(key), wrapped, back, err, key)
	}
}
