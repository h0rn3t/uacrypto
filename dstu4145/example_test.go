package dstu4145_test

import (
	"crypto/rand"
	"fmt"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/gost34311"
)

func Example() {
	c, err := dstu4145.NamedCurve(6) // M257
	if err != nil {
		panic(err)
	}
	key, err := dstu4145.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	digest := gost34311.Sum([]byte("message"))
	r, s, err := dstu4145.Sign(rand.Reader, key, digest[:])
	if err != nil {
		panic(err)
	}
	fmt.Println(dstu4145.Verify(key.Public(), digest[:], r, s))
	// Output: true
}

// A curve over an optimal normal basis is used as any other; it is not the
// curve of the same degree that NamedCurve returns.
func ExampleNamedCurveONB() {
	onb, err := dstu4145.NamedCurveONB(dstu4145.M233ONB)
	if err != nil {
		panic(err)
	}
	pb, err := dstu4145.NamedCurve(dstu4145.M233)
	if err != nil {
		panic(err)
	}
	key, err := dstu4145.GenerateKey(onb, rand.Reader)
	if err != nil {
		panic(err)
	}
	digest := gost34311.Sum([]byte("message"))
	r, s, err := dstu4145.Sign(rand.Reader, key, digest[:])
	if err != nil {
		panic(err)
	}
	fmt.Println(dstu4145.Verify(key.Public(), digest[:], r, s), onb.Params().M == pb.Params().M, onb == pb)
	// Output: true true false
}
