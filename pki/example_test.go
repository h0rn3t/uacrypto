package pki_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/kupyna"
	"github.com/h0rn3t/uacrypto/pki"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// exampleCertificate issues a certificate named name for the key spki, by
// issuer or, when it is nil, self-signed.
func exampleCertificate(name string, spki []byte, issuer *x509.Certificate, key crypto.Signer, profile pki.SignatureProfile) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if issuer == nil {
		tmpl.IsCA, tmpl.KeyUsage, issuer = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, tmpl
	}
	der := must(pki.IssueCertificate(context.Background(), rand.Reader, tmpl, issuer, spki, key, profile))
	return must(x509.ParseCertificate(der))
}

func exampleDSTU(name string) (*dstu4145.PrivateKey, *x509.Certificate) {
	key := must(dstu4145.GenerateKey(must(dstu4145.NamedCurve(dstu4145.M257)), rand.Reader))
	spki := must(pki.MarshalPublicKey(&pki.PublicKey{Key: key.Public(), DKE: dstu9311.DKE1()}))
	return key, exampleCertificate(name, spki, nil, pki.NewDSTUSigner(key), pki.DSTU4145Kupyna256)
}

func exampleECDSA(name string) (*ecdsa.PrivateKey, *x509.Certificate) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	return key, exampleCertificate(name, must(x509.MarshalPKIXPublicKey(key.Public())), nil, key, pki.ECDSASHA256)
}

// Two people sign one document, with DSTU 4145 and with ECDSA.
func ExampleCreateSignedData() {
	dstuKey, dstuCert := exampleDSTU("Олена")
	ecKey, ecCert := exampleECDSA("Тарас")

	document := strings.NewReader("договір") // any io.Reader, read once
	p7s, err := pki.CreateSignedData(context.Background(), rand.Reader, document, []pki.CMSSigner{
		{Certificate: dstuCert, Key: pki.NewDSTUSigner(dstuKey), Profile: pki.DSTU4145Kupyna256},
		{Certificate: ecCert, Key: ecKey, Profile: pki.ECDSASHA256},
	}, pki.SignedDataOptions{Detached: true})
	if err != nil {
		panic(err)
	}

	_, signers, err := pki.VerifySignedData(p7s, []byte("договір"), nil)
	if err != nil {
		panic(err)
	}
	var names []string
	for _, s := range signers {
		names = append(names, s.Certificate.Subject.CommonName)
	}
	slices.Sort(names) // SignerInfos go in the order of DER
	fmt.Println(names)
	// Output: [Олена Тарас]
}

// The second signature joins a document that is already signed.
func ExampleAddSigners() {
	firstKey, firstCert := exampleDSTU("Олена")
	secondKey, secondCert := exampleDSTU("Тарас")
	p7s := must(pki.SignData(rand.Reader, []byte("договір"), firstKey, firstCert, pki.SignOptions{}))

	both, err := pki.AddSigners(context.Background(), rand.Reader, p7s, nil, nil, []pki.CMSSigner{
		{Certificate: secondCert, Key: pki.NewDSTUSigner(secondKey), Profile: pki.DSTU4145GOST34311},
	}, pki.SignedDataOptions{})
	if err != nil {
		panic(err)
	}
	content, signers, err := pki.VerifySignedData(both, nil, nil)
	fmt.Println(string(content), len(signers), err)
	// Output: договір 2 <nil>
}

// The content stays where it is; only its digest is signed.
func ExampleCreateSignedDataDigest() {
	key, cert := exampleDSTU("Олена")
	sum := kupyna.Sum256([]byte("великий файл"))

	profile := pki.DSTU4145Kupyna256
	p7s, err := pki.CreateSignedDataDigest(context.Background(), rand.Reader,
		[]pki.ContentDigest{{Algorithm: profile.DigestAlgorithm(), Sum: sum[:]}},
		[]pki.CMSSigner{{Certificate: cert, Key: pki.NewDSTUSigner(key), Profile: profile}}, pki.SignedDataOptions{})
	if err != nil {
		panic(err)
	}
	_, _, err = pki.VerifySignedData(p7s, []byte("великий файл"), nil)
	fmt.Println(err)
	// Output: <nil>
}

// A PKCS#12 file for Java and OpenSSL, then the same keys in JKS.
func ExampleEncodePKCS12() {
	dstuKey, dstuCert := exampleDSTU("Олена")
	ecKey, ecCert := exampleECDSA("сервер")
	store := &pki.KeyStore{Entries: []pki.KeyStoreEntry{
		must(pki.NewKeyEntry("підпис", dstuKey, dstuCert)),
		must(pki.NewKeyEntry("tls", ecKey, ecCert)),
	}}
	p12, err := pki.EncodePKCS12(rand.Reader, store, "пароль", pki.PKCS12Protection{
		Hash: crypto.SHA256, MACHash: crypto.SHA256, Iterations: 10000, EncryptCertificates: true,
	})
	if err != nil {
		panic(err)
	}
	p12, err = pki.ChangePKCS12Password(rand.Reader, p12, "пароль", "новий пароль", pki.PKCS12Protection{
		Hash: crypto.SHA512, MACHash: crypto.SHA512, Iterations: 10000,
	})
	if err != nil {
		panic(err)
	}

	passwords := pki.JKSPasswords{Store: "сховище"}
	_, losses, err := pki.ConvertPKCS12ToJKS(rand.Reader, p12, "новий пароль", passwords, false)
	fmt.Println(errors.Is(err, pki.ErrConversionLoss), losses)
	jks, _, err := pki.ConvertPKCS12ToJKS(rand.Reader, p12, "новий пароль", passwords, true)
	if err != nil {
		panic(err)
	}
	back, err := pki.DecodeJKSKeyStore(jks, passwords)
	if err != nil {
		panic(err)
	}
	for _, e := range back.Entries {
		signer := must(e.Signer())
		fmt.Printf("%s: %T\n", e.Alias, signer)
	}
	// Output:
	// true [{підпис localKeyID} {tls localKeyID}]
	// підпис: *pki.DSTUSigner
	// tls: *ecdsa.PrivateKey
}

// memoryProvider stands for a client of a remote signing service.
type memoryProvider map[string]*ecdsa.PrivateKey

func (m memoryProvider) DescribeKey(_ context.Context, keyID string) (pki.ProviderKey, error) {
	key, ok := m[keyID]
	if !ok {
		return pki.ProviderKey{}, errors.New("no such key")
	}
	return pki.ProviderKey{Public: key.Public(), Profiles: []pki.SignatureProfile{pki.ECDSASHA256}}, nil
}

func (m memoryProvider) SignDigest(_ context.Context, keyID string, _ pki.SignatureProfile, digest []byte) ([]byte, error) {
	return m[keyID].Sign(rand.Reader, digest, crypto.SHA256)
}

// A CA whose key is in a remote service or an HSM (the hsm module) issues a
// certificate for a DSTU 4145 key.
func ExampleNewProviderSigner() {
	ctx := context.Background()
	provider := memoryProvider{"ca-2026": must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))}
	signer, err := pki.NewProviderSigner(ctx, provider, "ca-2026")
	if err != nil {
		panic(err)
	}
	ca := exampleCertificate("ЦСК", must(x509.MarshalPKIXPublicKey(signer.Public())), nil, signer, pki.ECDSASHA256)

	key := must(dstu4145.GenerateKey(must(dstu4145.NamedCurve(dstu4145.M257)), rand.Reader))
	spki := must(pki.MarshalPublicKey(&pki.PublicKey{Key: key.Public(), DKE: dstu9311.DKE1()}))
	cert := exampleCertificate("Олена", spki, ca, signer, pki.ECDSASHA256)

	path, err := pki.VerifyCertificate(cert, pki.VerifyOptions{Roots: []*x509.Certificate{ca}})
	fmt.Println(len(path), err)

	_, err = pki.NewProviderSigner(ctx, provider, "ca-2025")
	fmt.Println(err)
	// Output:
	// 2 <nil>
	// pki: key provider: describe "ca-2025" failed
}

// A full CRL and the delta CRL after it as one list of revoked certificates.
func ExampleMergeRevocationLists() {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ca := exampleCertificate("ЦСК", must(x509.MarshalPKIXPublicKey(key.Public())), nil, key, pki.ECDSASHA256)
	now := time.Now().Truncate(time.Second)
	issue := func(number int64, extensions []pkix.Extension, entries ...x509.RevocationListEntry) *x509.RevocationList {
		der := must(pki.IssueRevocationList(context.Background(), rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries, ExtraExtensions: extensions,
		}, ca, key, pki.ECDSASHA256))
		return must(pki.ParseRevocationList(der, ca))
	}
	full := issue(1, nil,
		x509.RevocationListEntry{SerialNumber: big.NewInt(101), RevocationTime: now, ReasonCode: 6}, // on hold
		x509.RevocationListEntry{SerialNumber: big.NewInt(102), RevocationTime: now, ReasonCode: 1})
	delta := issue(2, []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: []byte{2, 1, 1}}},
		x509.RevocationListEntry{SerialNumber: big.NewInt(101), RevocationTime: now, ReasonCode: 8}, // released
		x509.RevocationListEntry{SerialNumber: big.NewInt(103), RevocationTime: now, ReasonCode: 4})

	entries, err := pki.MergeRevocationLists(full, delta, ca, time.Time{})
	if err != nil {
		panic(err)
	}
	for _, e := range entries {
		fmt.Println(e.SerialNumber, e.ReasonCode)
	}
	// Output:
	// 102 1
	// 103 4
}
