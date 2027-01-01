package pki_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

// uapkiRecipient returns the key agreement key and certificate of the UAPKI
// tests (library/test/data/test-diia.p12 and diia-test-kep-7775604.cer).
func uapkiRecipient(t *testing.T) (*dstu4145.PrivateKey, *x509.Certificate) {
	t.Helper()
	store, err := pki.DecodePFX(readTestdata(t, "uapki-test-diia.p12"), "testpassword")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(readTestdata(t, "uapki-test-diia-encryption.cer"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.KeyFor(cert)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestDecryptUAPKIEnvelopedData(t *testing.T) {
	key, cert := uapkiRecipient(t)
	reference := []byte("uacrypto UAPKI CMS reference")
	for _, tt := range []struct {
		name string
		want []byte
	}{
		{"uapki-kupyna-kalyna-7.der", reference},
		{"uapki-kupyna-kalyna-8.der", reference},
		// x of the shared point starts with a zero byte, which the Kupyna KDF keeps
		{"uapki-kupyna-kalyna-7-zero-x.der", []byte{0x8a}},
		{"uapki-kupyna-kalyna-8-zero-x.der", []byte{0x8a}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pki.DecryptEnvelopedData(readTestdata(t, tt.name), key, cert, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("DecryptEnvelopedData(%s) = %x, want %x", tt.name, got, tt.want)
			}
		})
	}
}

// TestDecryptUAPKIEnvelopedDataKupynaOriginator opens envelopes of UAPKI
// 3.0.0-rc.1, whose originatorKey is named by the basis and the hash of the KDF
// and has NULL parameters (order 687 of 2020-10-27, clause 3).
func TestDecryptUAPKIEnvelopedDataKupynaOriginator(t *testing.T) {
	pbKey, pbCert := uapkiRecipient(t)
	onbKey, err := pki.ParsePKCS8PrivateKey(readTestdata(t, "uapki-rc1-onb.p8"))
	if err != nil {
		t.Fatal(err)
	}
	onbCert, err := x509.ParseCertificate(readTestdata(t, "uapki-rc1-onb.cer"))
	if err != nil {
		t.Fatal(err)
	}
	pbOID := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 6, 1, 1})
	onbOID := mustMarshal(t, asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 6, 1, 2})
	want := []byte("uacrypto UAPKI CMS reference")
	for _, tt := range []struct {
		name            string
		key             *dstu4145.PrivateKey
		cert            *x509.Certificate
		oid, otherBasis []byte
	}{
		{"uapki-rc1-pb.der", pbKey, pbCert, pbOID, onbOID},
		{"uapki-rc1-onb.der", onbKey, onbCert, onbOID, pbOID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			der := readTestdata(t, tt.name)
			got, err := pki.DecryptEnvelopedData(der, tt.key, tt.cert, nil)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("DecryptEnvelopedData(%s) = %q, %v, want %q", tt.name, got, err, want)
			}

			if n := bytes.Count(der, tt.oid); n != 1 {
				t.Fatalf("%s has the originator algorithm %d times, want 1", tt.name, n)
			}
			wrong := bytes.Replace(der, tt.oid, tt.otherBasis, 1)
			if got, err := pki.DecryptEnvelopedData(wrong, tt.key, tt.cert, nil); !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
				t.Errorf("DecryptEnvelopedData(%s, originator of the other basis) = %q, %v, want %v", tt.name, got, err, x509.ErrUnsupportedAlgorithm)
			}
		})
	}
}

// TestDecryptKalynaEnvelopeAlgorithms changes the algorithms of the
// KeyAgreeRecipientInfo of a UAPKI envelope that decrypts.
func TestDecryptKalynaEnvelopeAlgorithms(t *testing.T) {
	key, cert := uapkiRecipient(t)
	der := readTestdata(t, "uapki-kupyna-kalyna-7.der")
	wrapWith := func(t *testing.T, alg pkix.AlgorithmIdentifier) asn1.RawValue {
		t.Helper()
		b, err := asn1.Marshal(alg)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: b}
	}
	kalynaWrap := asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 3, 11}
	gostWrap := asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 1, 5}
	for _, tt := range []struct {
		name string
		edit func(t *testing.T, kari *testKARI)
	}{
		{"unknown KDF", func(_ *testing.T, kari *testKARI) {
			kari.KeyEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 9}
		}},
		{"GOST28147Wrap under the Kupyna KDF", func(t *testing.T, kari *testKARI) {
			kari.KeyEncryptionAlgorithm.Parameters = wrapWith(t, pkix.AlgorithmIdentifier{Algorithm: gostWrap, Parameters: asn1.NullRawValue})
		}},
		{"Dstu7624Wrap without NULL parameters", func(t *testing.T, kari *testKARI) {
			kari.KeyEncryptionAlgorithm.Parameters = wrapWith(t, pkix.AlgorithmIdentifier{Algorithm: kalynaWrap})
		}},
		{"Dstu7624Wrap with other parameters", func(t *testing.T, kari *testKARI) {
			kari.KeyEncryptionAlgorithm.Parameters = wrapWith(t, pkix.AlgorithmIdentifier{Algorithm: kalynaWrap, Parameters: asn1.RawValue{FullBytes: []byte{0x04, 0x00}}})
		}},
		{"Dstu7624Wrap under the GOST 34.311 KDF", func(_ *testing.T, kari *testKARI) {
			kari.KeyEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 4}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			edited := editEnvelope(t, der, func(_ *testEnvelope, kari *testKARI) { tt.edit(t, kari) })
			if got, err := pki.DecryptEnvelopedData(edited, key, cert, nil); !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
				t.Errorf("DecryptEnvelopedData = %x, %v, want %v", got, err, x509.ErrUnsupportedAlgorithm)
			}
		})
	}
}

func TestEncryptEnvelopedDataKalyna(t *testing.T) {
	first := newEnvelopeParty(t, 6, "first")
	second := newEnvelopeParty(t, 9, "second")
	want := []byte("Kalyna CFB with a partial block")
	der, err := pki.EncryptEnvelopedDataKalyna(rand.Reader, want, []*x509.Certificate{first.cert, second.cert})
	if err != nil {
		t.Fatal(err)
	}
	for _, party := range []envelopeParty{first, second} {
		got, err := pki.DecryptEnvelopedData(der, party.key, party.cert, nil)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("DecryptEnvelopedData(%s) = %q, %v, want %q", party.cert.Subject, got, err, want)
		}
	}

	der, err = pki.EncryptEnvelopedDataKalyna(rand.Reader, want, []*x509.Certificate{first.cert})
	if err != nil {
		t.Fatal(err)
	}
	tampered := editEnvelope(t, der, func(_ *testEnvelope, kari *testKARI) {
		kari.RecipientEncryptedKeys[0].EncryptedKey[0] ^= 1
	})
	if got, err := pki.DecryptEnvelopedData(tampered, first.key, first.cert, nil); got != nil || err == nil || !strings.Contains(err.Error(), "wrapped key does not match its MAC") {
		t.Errorf("DecryptEnvelopedData returned %d bytes, %v, want a wrapped-key MAC error", len(got), err)
	}

	cert := *first.cert
	cert.KeyUsage = x509.KeyUsageDigitalSignature
	if got, err := pki.EncryptEnvelopedDataKalyna(rand.Reader, want, []*x509.Certificate{&cert}); got != nil || err == nil || !strings.Contains(err.Error(), "keyAgreement") {
		t.Errorf("EncryptEnvelopedDataKalyna returned %d bytes, %v, want a keyAgreement error", len(got), err)
	}
}
