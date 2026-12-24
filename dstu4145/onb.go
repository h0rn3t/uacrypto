package dstu4145

import (
	"fmt"
	"math/big"
	"sync"
)

// An onbBasis converts field elements between the polynomial basis, in which
// all arithmetic runs, and the optimal normal basis θ, θ^2, θ^4, …, θ^(2^(m-1))
// of DSTU 4145-2002, in which a curve of that basis writes its parameters,
// public keys, digests and r. The basis is type II, and θ is the root that
// cryptonite and UAPKI use; another conjugate would rotate the basis and give
// the same encodings.
//
// In the normal basis bit m-1-j of the integer is the coefficient of θ^(2^j).
type onbBasis struct {
	poly []felem // poly[i] is the element of bit i of the normal basis, in the polynomial one
	norm []felem // norm[i] is x^i in the normal basis
}

// newONBBasis returns the conversions for f and theta, a root in the
// polynomial basis. It panics when theta does not generate a normal basis:
// the roots are constants.
func newONBBasis(f *field, theta felem) *onbBasis {
	b := &onbBasis{poly: make([]felem, f.m), norm: make([]felem, f.m)}
	for i := f.m - 1; i >= 0; i-- {
		b.poly[i] = theta
		theta = f.sqr(theta)
	}
	// Gauss–Jordan elimination turns the rows poly | identity into identity | norm.
	rows := append([]felem(nil), b.poly...)
	for i := range b.norm {
		b.norm[i][i/64] = 1 << (i % 64)
	}
	bit := func(a *felem, i int) uint64 { return a[i/64] >> (i % 64) & 1 }
	for col := range f.m {
		pivot := col
		for pivot < f.m && bit(&rows[pivot], col) == 0 {
			pivot++
		}
		if pivot == f.m {
			panic("dstu4145: the root does not generate a normal basis")
		}
		rows[col], rows[pivot] = rows[pivot], rows[col]
		b.norm[col], b.norm[pivot] = b.norm[pivot], b.norm[col]
		for i := range rows {
			if i != col && bit(&rows[i], col) == 1 {
				rows[i] = f.add(rows[i], rows[col])
				b.norm[i] = f.add(b.norm[i], b.norm[col])
			}
		}
	}
	return b
}

// combine returns the sum of the images of the bits set in a. It reads every
// image and masks it, so that its time does not depend on a.
func combine(images []felem, a felem) felem {
	var sum felem
	for i := range images {
		mask := -(a[i/64] >> (i % 64) & 1)
		for j := range sum {
			sum[j] ^= images[i][j] & mask
		}
	}
	return sum
}

// decode returns the element that a stands for in the encodings of c.
func (c *Curve) decode(a felem) felem {
	if c.onb == nil {
		return a
	}
	return combine(c.onb.poly, a)
}

// encode is the inverse of decode.
func (c *Curve) encode(a felem) felem {
	if c.onb == nil {
		return a
	}
	return combine(c.onb.norm, a)
}

// onbCurves are the curves of DSTU 4145-2002 over an optimal normal basis,
// the parameters in that basis, as cryptonite (DSTU4145_PARAMS_ID_M…_ONB) and
// UAPKI define them; the index is the last arc of the OID.
var onbCurves = sync.OnceValue(func() [5]*Curve {
	curve := func(f field, a uint64, theta, b, n, gx, gy string) *Curve {
		nInt := hexInt(n)
		c := &Curve{f: f, a: a, n: nInt, ord: newOrder(nInt), onb: newONBBasis(&f, feFromBig(hexInt(theta)))}
		c.b = c.decode(feFromBig(hexInt(b)))
		c.g = point{x: c.decode(feFromBig(hexInt(gx))), y: c.decode(feFromBig(hexInt(gy)))}
		return c
	}
	return [5]*Curve{
		curve(newField(173, 1, 2, 10), 0, "D4E82948D06BDD9FD5499BE5BBDF3C17C5CD81C3A95",
			"43D7E139319F43BA00944915740E1E6651B06E278C7", "800000000000000000000189B4E67606E3825BB2831",
			"A3B8B8D704089B24318CAA51917CB6E424B4E6DEA56", "5A43D5EE1F400349CF35150C74F119A39145F0CB08"),
		curve(newField(179, 1, 2, 4), 1, "2FA11E836E4A0593591138945241F2A04D54D579B4561",
			"19C9EBC4FD8308193D3A61762C547C82F2E6B2182CBCB", "3FFFFFFFFFFFFFFFFFFFFFFB981960435FE5AB64236EF",
			"11F4112265410477159E0D3E39BC4AC4ADE43B21B66B9", "2CA5F0B34C61A86216F13766591CB266E2819EE582B3C"),
		curve(newField(191, 9), 1, "58FE12F51AA53FBFDBA92F16B5A08FB172D99A84CDAC542B",
			"13871C9D29D6CEEA740FD57444F72FDBAE559C13A1E31EF8", "40000000000000000000000069A779CAC1DABC6788F7474F",
			"7159E0D3E39BC4AC4ADE43B21B66B94F2AF25ABEEB1D85D3", "57E45D546BE6201E9705E029535D009D31F51D81E18226BE"),
		curve(newField(233, 1, 4, 9), 1, "18F49D2701BB0AA979FF19BA6C213201AD8C05DEC61F4741C845BC5BFAB",
			"80F920952A702C75B704A424C018EEA55AA44664F3A003E0962D4F9A8E", "1000000000000000000000000000013E974E72F8A6922031D2603CFE0D7",
			"A0823B8ACF069F1CDE256256F21D90DB35CA795792D5F758EC2E9992FB", "19DAE222AF326D33AFB7761953F624A23D3EB1CA7A1C300F0AA9953CA85"),
		curve(newField(431, 1, 3, 5), 1, "4513A0D22D332F6EF68F26C3169AE670730EBCDCC78A81AE24C3B13124E4ADDE4DB8A984C755F6607D537EAE7E6CB575664922585A59",
			"53FB7AF7B4407000A6F226AD6BAD28378646BD83F1F940810A4C19536EE65E53F40F973F2F06C5E80EFE3B43651BD5FF8B06BA5F9299", "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBA3175458009A8C0A724F02F81AA8A1FCBAF80D90C7A95110504CF",
			"2020182CFCD7C724157B363D4ABFD4C16251773C595D4E5C88572FA9D5EBB58142326448C08D3EE3E17E40B835D3090DCFBA7C5ADEA6", "18E1B6EFB28EEF8A1F9C1859ED57C74CA747E4E1A60294C005D1920E80903A432929855828DD7F21714F837E119A044987F00110ADAD"),
	}
})

// Numbers of the curves over an optimal normal basis for NamedCurveONB. They
// share the degree m with a curve of NamedCurve but are other curves: a key
// of one is never a key of the other.
const (
	M173ONB = iota
	M179ONB
	M191ONB
	M233ONB
	M431ONB
)

// NamedCurveONB returns the curve of DSTU 4145-2002 over an optimal normal
// basis with the given number, the last arc of its OID
// 1.2.804.2.1.1.1.1.3.1.2.2.id: 0 — M173, 1 — M179, 2 — M191, 3 — M233,
// 4 — M431. On such a curve the field elements in PublicKey.Bytes,
// CurveParams and ECDH secrets, and the digest that Sign and Verify take, are
// in the normal basis, as in cryptonite and UAPKI; the functions of the
// package are used the same way as on the other curves.
func NamedCurveONB(id int) (*Curve, error) {
	curves := onbCurves()
	if id < 0 || id >= len(curves) {
		return nil, fmt.Errorf("dstu4145: unknown named curve %d over an optimal normal basis", id)
	}
	return curves[id], nil
}

// IsONB reports whether c is a curve of NamedCurveONB.
func (c *Curve) IsONB() bool { return c.onb != nil }

// paramB returns the coefficient b in the encoding of c.
func (c *Curve) paramB() *big.Int { return c.encode(c.b).big() }
