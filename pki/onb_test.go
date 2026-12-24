package pki_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/pki"
)

// The OIDs of DSTU 4145 over an optimal normal basis in cryptonite and UAPKI.
var (
	oidONBLE = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2}
	oidONBBE = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2, 1, 1}
)

// spkiWithParams is a SubjectPublicKeyInfo with the curve in DER as it is.
func spkiWithParams(t *testing.T, alg asn1.ObjectIdentifier, curve, point []byte) []byte {
	t.Helper()
	params := mustMarshal(t, struct{ Curve asn1.RawValue }{asn1.RawValue{FullBytes: curve}})
	key := mustMarshal(t, point)
	return mustMarshal(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: alg, Parameters: asn1.RawValue{FullBytes: params}}, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
}

func reversedBytes(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[len(b)-1-i] = v
	}
	return r
}

// testdata/uapki-onb-params.txt holds the DSTU4145ECBinary of each curve as
// UAPKI has it, for the little-endian and the big-endian algorithm.
func TestONBKeyFormats(t *testing.T) {
	id := 0
	for line := range strings.Lines(string(readTestdata(t, "uapki-onb-params.txt"))) {
		f := strings.Fields(line)
		curveID := id
		id++
		t.Run("M"+f[0], func(t *testing.T) {
			t.Parallel()
			le, be := mustHex(t, f[1]), mustHex(t, f[2])
			curve, err := dstu4145.NamedCurveONB(curveID)
			if err != nil {
				t.Fatal(err)
			}
			key, err := dstu4145.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			point := key.Public().Bytes()
			named := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2, 2, curveID})

			// every form of the SPKI gives the key back and goes into a certificate unchanged
			spkis := map[string][]byte{
				"explicit little-endian": spkiWithParams(t, oidONBLE, le, reversedBytes(point)),
				"explicit big-endian":    spkiWithParams(t, oidONBBE, be, point),
				"named little-endian":    spkiWithParams(t, oidONBLE, named, reversedBytes(point)),
				"named big-endian":       spkiWithParams(t, oidONBBE, named, point),
			}
			if got := marshalKey(t, key); !bytes.Equal(got, spkis["named little-endian"]) {
				t.Errorf("MarshalPublicKey = %x, want %x", got, spkis["named little-endian"])
			}
			for name, spki := range spkis {
				pub, err := pki.ParsePublicKey(spki)
				if err != nil {
					t.Fatalf("ParsePublicKey(%s) error = %v", name, err)
				}
				if pub.Key.Curve() != curve || !bytes.Equal(pub.Key.Bytes(), point) {
					t.Errorf("ParsePublicKey(%s) = %x, want %x on the curve", name, pub.Key.Bytes(), point)
				}
				checkONBCertificate(t, name, key, spki)
			}

			named8, err := pki.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			iit8, err := pki.MarshalIITPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(iit8, le) {
				t.Errorf("the explicit parameters in %x are not those of UAPKI, %x", iit8, le)
			}
			for name, der := range map[string][]byte{"named": named8, "IIT": iit8} {
				back, err := pki.ParsePKCS8PrivateKey(der)
				if err != nil {
					t.Fatalf("ParsePKCS8PrivateKey(%s) error = %v", name, err)
				}
				if back.Public().Curve() != curve || !bytes.Equal(back.Bytes(), key.Bytes()) {
					t.Errorf("ParsePKCS8PrivateKey(%s) = another key", name)
				}
			}

			// the algorithm names one basis, the parameters the other
			pbNamed := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 1, 2, curveID})
			changed := bytes.Clone(le)
			changed[bytes.Index(changed, []byte{0x04})+4] ^= 1 // a byte of b
			for name, spki := range map[string][]byte{
				"ONB curve under the PB algorithm":           spkiWithParams(t, oidLE, le, reversedBytes(point)),
				"ONB curve OID under the PB algorithm":       spkiWithParams(t, oidLE, named, reversedBytes(point)),
				"PB curve OID under the ONB algorithm":       spkiWithParams(t, oidONBLE, pbNamed, reversedBytes(point)),
				"big-endian parameters as little-endian":     spkiWithParams(t, oidONBLE, be, reversedBytes(point)),
				"another coefficient b under the same field": spkiWithParams(t, oidONBLE, changed, reversedBytes(point)),
			} {
				if pub, err := pki.ParsePublicKey(spki); err == nil {
					t.Errorf("ParsePublicKey(%s) = %v, want an error", name, pub)
				}
			}
			if bad := bytes.Replace(named8, mustMarshal(t, oidONBBE), mustMarshal(t, oidBE), 1); len(bad) != len(named8) {
				t.Error("the test expects OIDs of one length")
			} else if _, err := pki.ParsePKCS8PrivateKey(bad); err == nil {
				t.Error("ParsePKCS8PrivateKey of an ONB curve under the PB algorithm succeeded")
			}

			pfx, err := pki.EncodePFX(rand.Reader, &pki.PFX{Keys: []*dstu4145.PrivateKey{key}}, "password", 1)
			if err != nil {
				t.Fatal(err)
			}
			if back, err := pki.DecodePFX(pfx, "password"); err != nil || len(back.Keys) != 1 || !bytes.Equal(back.Keys[0].Bytes(), key.Bytes()) {
				t.Errorf("DecodePFX(EncodePFX(ONB key)) = %v, %v", back, err)
			}
			if _, err := pki.MarshalPublicKey(&pki.PublicKey{Key: key.Public(), DKE: dstu9311.DKE1()}); err != nil {
				t.Error(err)
			}
		})
	}
	if id != 5 {
		t.Errorf("%d curves in the table, want 5", id)
	}
}

// checkONBCertificate issues a self-signed certificate over spki, which must
// go into it unchanged, and signs CMS with it.
func checkONBCertificate(t *testing.T, name string, key *dstu4145.PrivateKey, spki []byte) {
	t.Helper()
	tmpl := rootTemplate()
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, spki, key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s) error = %v", name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, spki) {
		t.Errorf("CreateCertificate(%s) wrote another SubjectPublicKeyInfo", name)
	}
	if alg, err := pki.CertificateSignatureAlgorithm(cert); err != nil || !alg.Equal(oidONBLE) {
		t.Errorf("CertificateSignatureAlgorithm = %v, %v, want %v", alg, err, oidONBLE)
	}
	if err := pki.CheckCertificateSignature(cert, cert); err != nil {
		t.Errorf("CheckCertificateSignature(%s) = %v", name, err)
	}
	for _, gost := range []bool{false, true} {
		signed, err := pki.SignData(rand.Reader, []byte("ОНБ"), key, cert, pki.SignOptions{GOST34311: gost})
		if err != nil {
			t.Fatalf("SignData(%s) error = %v", name, err)
		}
		if _, _, err := pki.VerifySignedData(signed, nil, nil); err != nil {
			t.Errorf("VerifySignedData(%s, GOST34311 %v) error = %v", name, gost, err)
		}
	}
}

// testdata/cryptonite-onb-cms.txt holds a certificate and a CMS signature with
// GOST 34.311 that cryptonite made for each curve (make -C parity
// cryptonite-cms).
func TestVerifySignedDataCryptoniteONB(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(readTestdata(t, "cryptonite-onb-cms.txt"))), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines, want one for each curve", len(lines))
	}
	for _, line := range lines {
		f := strings.Fields(line)
		cert, err := x509.ParseCertificate(mustHex(t, f[1]))
		if err != nil {
			t.Fatal(err)
		}
		der := mustHex(t, f[2])
		content, signers, err := pki.VerifySignedData(der, nil, nil)
		if err != nil || string(content) != "договір "+f[0] || len(signers) != 1 || !signers[0].Certificate.Equal(cert) {
			t.Errorf("VerifySignedData(%s) = %q, %d signers, %v", f[0], content, len(signers), err)
		}
		if alg := parseTestSignedData(t, der).SignerInfos[0].SignatureAlgorithm.Algorithm; !alg.Equal(oidONBLE) {
			t.Errorf("%s: signature algorithm %v, want %v", f[0], alg, oidONBLE)
		}
		der[bytes.Index(der, content)] ^= 1
		if _, _, err := pki.VerifySignedData(der, nil, nil); err == nil {
			t.Errorf("VerifySignedData(%s with other content) error = nil", f[0])
		}
	}
}
