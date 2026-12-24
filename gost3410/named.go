package gost3410

import (
	"fmt"
	"math/big"
)

// Numbers of the named curves for NamedCurve and NamedCurveParams, those of
// cryptonite (GOST3410_PARAMS_ID_<id>).
const (
	TestCurve  = iota + 1 // the example of GOST R 34.10-2001 (RFC 5832, 7.1): never for real keys
	CryptoProA            // id-GostR3410-2001-CryptoPro-A-ParamSet of RFC 4357
	CryptoProB            // id-GostR3410-2001-CryptoPro-B-ParamSet of RFC 4357
	CryptoProC            // id-GostR3410-2001-CryptoPro-C-ParamSet of RFC 4357
	P256                  // NIST P-256 (SEC 2 secp256r1)
)

// namedParams are p, a, b, q, x and y of the named curves in hex, from
// cryptonite's gost3410_params_internal.c; the index is the number less one.
var namedParams = [5][6]string{
	{ // 1: the test curve of GOST R 34.10-2001 (RFC 5832, 7.1)
		"8000000000000000000000000000000000000000000000000000000000000431",
		"0000000000000000000000000000000000000000000000000000000000000007",
		"5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
		"8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3",
		"0000000000000000000000000000000000000000000000000000000000000002",
		"08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8",
	},
	{ // 2: id-GostR3410-2001-CryptoPro-A-ParamSet
		"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97",
		"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
		"00000000000000000000000000000000000000000000000000000000000000a6",
		"ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893",
		"0000000000000000000000000000000000000000000000000000000000000001",
		"8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
	},
	{ // 3: id-GostR3410-2001-CryptoPro-B-ParamSet
		"8000000000000000000000000000000000000000000000000000000000000c99",
		"8000000000000000000000000000000000000000000000000000000000000c96",
		"3e1af419a269a5f866a7d3c25c3df80ae979259373ff2b182f49d4ce7e1bbc8b",
		"800000000000000000000000000000015f700cfff1a624e5e497161bcc8a198f",
		"0000000000000000000000000000000000000000000000000000000000000001",
		"3fa8124359f96680b83d1c3eb2c070e5c545c9858d03ecfb744bf8d717717efc",
	},
	{ // 4: id-GostR3410-2001-CryptoPro-C-ParamSet
		"9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d759b",
		"9b9f605f5a858107ab1ec85e6b41c8aacf846e86789051d37998f7b9022d7598",
		"000000000000000000000000000000000000000000000000000000000000805a",
		"9b9f605f5a858107ab1ec85e6b41c8aa582ca3511eddfb74f02f3a6598980bb9",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"41ece55743711a8c3cbf3783cd08c0ee4d4dc440d4641a8f366e550dfdb3bb67",
	},
	{ // 5: NIST P-256
		"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
		"ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
		"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
		"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
		"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
		"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
	},
}

// NamedCurveParams returns the parameters of the named curve with the given
// number, TestCurve through P256, for NewCurve. Every call returns new
// integers, so changing them affects no curve and no later call. An unknown
// number is an error.
func NamedCurveParams(id int) (CurveParams, error) {
	if id < 1 || id > len(namedParams) {
		return CurveParams{}, fmt.Errorf("gost3410: unknown named curve %d, want 1..%d", id, len(namedParams))
	}
	var v [6]*big.Int
	for i, s := range namedParams[id-1] {
		n, ok := new(big.Int).SetString(s, 16)
		if !ok {
			panic("gost3410: bad curve constant " + s)
		}
		v[i] = n
	}
	return CurveParams{P: v[0], A: v[1], B: v[2], Q: v[3], X: v[4], Y: v[5]}, nil
}

// NamedCurve returns the named curve with the given number, NewCurve of its
// NamedCurveParams; keep the curve instead of asking for it again, as the
// parameters are checked every time.
func NamedCurve(id int) (*Curve, error) {
	params, err := NamedCurveParams(id)
	if err != nil {
		return nil, err
	}
	return NewCurve(params)
}
