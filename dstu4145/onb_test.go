package dstu4145

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// testdata/cryptonite_onb.txt is the output of parity/cryptonite/params.c:
// keys and signatures of cryptonite on the curves over an optimal normal
// basis, with the per-signature secrets.
func TestONBCryptonite(t *testing.T) {
	table, err := os.ReadFile("testdata/cryptonite_onb.txt")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{"173": M173ONB, "179": M179ONB, "191": M191ONB, "233": M233ONB, "431": M431ONB}
	seen := map[string]int{}
	for line := range strings.Lines(string(table)) {
		f := strings.Fields(line)
		seen[f[0]]++
		c, err := NamedCurveONB(ids[f[0]])
		if err != nil {
			t.Fatalf("NamedCurveONB(M%s) error = %v", f[0], err)
		}
		be := func(i int) []byte { // integers and points are little-endian in the table
			b, err := hex.DecodeString(f[i])
			if err != nil {
				t.Fatal(err)
			}
			slices.Reverse(b)
			return b
		}
		size := (c.n.BitLen() + 7) / 8
		d, q, hash, e, r, s := be(1), be(2), be(3), be(4), new(big.Int).SetBytes(be(5)), new(big.Int).SetBytes(be(6))
		slices.Reverse(hash)

		// key generation from the bytes of d
		key, err := GenerateKey(c, bytes.NewReader(new(big.Int).SetBytes(d).FillBytes(make([]byte, size))))
		if err != nil {
			t.Fatalf("M%s: GenerateKey error = %v", f[0], err)
		}
		if got := key.Public().Bytes(); !bytes.Equal(got, q) {
			t.Errorf("M%s: public key of %x = %x, want %x", f[0], d, got, q)
		}
		pub, err := ParsePublicKey(c, q)
		if err != nil {
			t.Fatalf("M%s: ParsePublicKey(%x) error = %v", f[0], q, err)
		}
		if !Verify(pub, hash, r, s) {
			t.Errorf("M%s: the signature of cryptonite over %x does not verify", f[0], hash)
		}
		// the same per-signature secret, cut to one bit below n as cryptonite cuts it
		secret := truncate(new(big.Int).SetBytes(e), c.n.BitLen()-1).FillBytes(make([]byte, size))
		gotR, gotS, err := Sign(bytes.NewReader(secret), key, hash)
		if err != nil || gotR.Cmp(r) != 0 || gotS.Cmp(s) != 0 {
			t.Errorf("M%s: Sign(%x) = (%x, %x), %v, want (%x, %x)", f[0], hash, gotR, gotS, err, r, s)
		}
		hash[0] ^= 1
		if Verify(pub, hash, r, s) {
			t.Errorf("M%s: the signature verifies over another digest", f[0])
		}
	}
	for m := range ids {
		if seen[m] == 0 {
			t.Errorf("no case for M%s", m)
		}
	}
}

func TestONBCurves(t *testing.T) {
	for id, c := range onbCurves() {
		t.Run("M"+strconv.Itoa(c.f.m), func(t *testing.T) {
			t.Parallel()
			if !c.isOnCurve(c.g) || !c.scalarMultVartime(c.g, c.n).inf {
				t.Error("the base point is not of order n on the curve")
			}
			p := c.Params()
			if back, err := CurveFromParams(p); err != nil || back != c {
				t.Errorf("CurveFromParams(Params()) = %v, %v, want curve %d", back, err, id)
			}
			// the degree alone never selects the polynomial basis, nor the other way round
			p.ONB = false
			if _, err := CurveFromParams(p); err == nil {
				t.Error("CurveFromParams took the ONB parameters for a polynomial basis")
			}
			for _, pb := range namedCurves() {
				q := pb.Params()
				q.ONB = true
				if _, err := CurveFromParams(q); err == nil {
					t.Errorf("CurveFromParams took the parameters of M%d in a polynomial basis for ONB", pb.f.m)
				}
			}

			a, err := GenerateKey(c, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			b, err := GenerateKey(c, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			x, err := a.ECDH(b.Public())
			if err != nil {
				t.Fatal(err)
			}
			if y, err := b.ECDH(a.Public()); err != nil || !bytes.Equal(x, y) {
				t.Errorf("ECDH = %x and %x, %v, want equal secrets", x, y, err)
			}
			zero := make([]byte, 32) // the zero digest stands for the element 1
			r, s, err := Sign(rand.Reader, a, zero)
			if err != nil || !Verify(a.Public(), zero, r, s) {
				t.Errorf("Sign and Verify of a zero digest failed: %v", err)
			}
		})
	}
	for _, id := range []int{-1, 5} {
		if _, err := NamedCurveONB(id); err == nil {
			t.Errorf("NamedCurveONB(%d) error = nil, want an error", id)
		}
	}
}
