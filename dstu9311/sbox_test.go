package dstu9311

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
)

// testdata/cryptonite_sbox.txt is the output of parity/cryptonite/params.c:
// the packed S-box of every cryptonite ID and an ECB encryption under it.
func TestNamedSboxCryptonite(t *testing.T) {
	table, err := os.ReadFile("testdata/cryptonite_sbox.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(table)), "\n")
	if len(lines) != 18 {
		t.Fatalf("the table has %d lines, want 18", len(lines))
	}
	for _, line := range lines {
		f := strings.Fields(line)
		id, err := strconv.Atoi(f[0])
		if err != nil {
			t.Fatal(err)
		}
		packed, key, plaintext, want := mustHex(t, f[1]), mustHex(t, f[2]), mustHex(t, f[3]), mustHex(t, f[4])
		sbox, err := NamedSbox(id)
		if err != nil {
			t.Fatalf("NamedSbox(%d) error = %v", id, err)
		}
		if got := PackDKE(sbox); !bytes.Equal(got, packed) {
			t.Errorf("PackDKE(NamedSbox(%d)) = %x, want %x", id, got, packed)
		}
		block, err := NewCipher(key, sbox)
		if err != nil {
			t.Fatalf("NewCipher(NamedSbox(%d)) error = %v", id, err)
		}
		got := make([]byte, len(plaintext))
		for i := 0; i < len(got); i += BlockSize {
			block.Encrypt(got[i:], plaintext[i:])
		}
		if !bytes.Equal(got, want) {
			t.Errorf("ECB of %x under NamedSbox(%d) = %x, want %x", plaintext, id, got, want)
		}
	}
}

func TestNamedSboxUnknown(t *testing.T) {
	for _, id := range []int{-1, 0, 19} {
		if s, err := NamedSbox(id); err == nil {
			t.Errorf("NamedSbox(%d) = %v, want an error", id, s)
		}
	}
}
