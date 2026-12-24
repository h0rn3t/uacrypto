package gost3410_test

import (
	"crypto/rand"
	"fmt"

	"github.com/h0rn3t/uacrypto/gost3410"
	"github.com/h0rn3t/uacrypto/gost34311"
)

func ExampleNamedCurve() {
	curve, err := gost3410.NamedCurve(gost3410.CryptoProA)
	if err != nil {
		panic(err)
	}
	key, err := gost3410.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	digest := gost34311.Sum([]byte("message"))
	r, s, err := gost3410.Sign(rand.Reader, key, digest[:])
	if err != nil {
		panic(err)
	}
	fmt.Println(gost3410.Verify(key.Public(), digest[:], r, s))
	// Output: true
}
