package gost3410

import (
	"encoding/hex"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// testdata/cryptonite_params.txt is the output of parity/cryptonite/params.c:
// for every parameter set of cryptonite a key, a digest and a signature.
func TestNamedCurveCryptonite(t *testing.T) {
	table, err := os.ReadFile("testdata/cryptonite_params.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(table)), "\n")
	if len(lines) != 5 {
		t.Fatalf("the table has %d lines, want 5", len(lines))
	}
	for _, line := range lines {
		f := strings.Fields(line)
		id, err := strconv.Atoi(f[0])
		if err != nil {
			t.Fatal(err)
		}
		var v [5][]byte // d, qx||qy, hash, r, s, integers little-endian
		for i := range v {
			if v[i], err = hex.DecodeString(f[i+1]); err != nil {
				t.Fatal(err)
			}
		}
		named, err := NamedCurve(id)
		if err != nil {
			t.Fatalf("NamedCurve(%d) error = %v", id, err)
		}
		params, err := NamedCurveParams(id)
		if err != nil {
			t.Fatalf("NamedCurveParams(%d) error = %v", id, err)
		}
		for name, c := range map[string]*Curve{"NamedCurve": named, "NewCurve": mustCurve(t, params)} {
			d := slices.Clone(v[0])
			slices.Reverse(d)
			key, err := NewPrivateKey(c, d)
			if err != nil {
				t.Fatalf("%s(%d): NewPrivateKey error = %v", name, id, err)
			}
			if got := key.Public().Bytes(); !slices.Equal(got, v[1]) {
				t.Errorf("%s(%d): public key %x, want %x", name, id, got, v[1])
			}
			if !Verify(key.Public(), v[2], leInt(v[3]), leInt(v[4])) {
				t.Errorf("%s(%d): the signature of cryptonite does not verify", name, id)
			}
		}
	}
}

func TestNamedCurveParamsAreCopies(t *testing.T) {
	first, err := NamedCurveParams(CryptoProA)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*big.Int{first.P, first.A, first.B, first.Q, first.X, first.Y} {
		v.SetInt64(1)
	}
	second, err := NamedCurveParams(CryptoProA)
	if err != nil {
		t.Fatal(err)
	}
	want := cryptoProAParams(t)
	if second.P.Cmp(want.P) != 0 || second.A.Cmp(want.A) != 0 || second.B.Cmp(want.B) != 0 ||
		second.Q.Cmp(want.Q) != 0 || second.X.Cmp(want.X) != 0 || second.Y.Cmp(want.Y) != 0 {
		t.Errorf("NamedCurveParams after a caller changed the first result = %v, want %v", second, want)
	}
}

func TestNamedCurveUnknown(t *testing.T) {
	for _, id := range []int{-1, 0, 6} {
		if _, err := NamedCurve(id); err == nil {
			t.Errorf("NamedCurve(%d) error = nil, want an error", id)
		}
	}
}
