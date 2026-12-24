package certstore_test

import (
	"crypto/x509"
	"fmt"
	"os"

	"github.com/h0rn3t/uacrypto/certstore"
)

func Example() {
	dir, err := os.MkdirTemp("", "certstore")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }() // a temporary directory
	der, err := os.ReadFile("../pki/testdata/czo-2020.der")
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	store, err := certstore.Open(dir)
	if err != nil {
		panic(err)
	}
	if err := store.Import(certstore.Entry{Alias: "ЦЗО 2020", Certificate: cert}); err != nil {
		panic(err)
	}
	found, err := store.Find(certstore.Query{PublicKey: cert.RawSubjectPublicKeyInfo, KeyUsage: x509.KeyUsageCertSign})
	if err != nil {
		panic(err)
	}
	for _, e := range found {
		fmt.Println(e.Alias)
	}
	fmt.Println(store.Close())
	// Output:
	// ЦЗО 2020
	// <nil>
}
