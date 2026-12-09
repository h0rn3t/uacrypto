package main

import (
	"bytes"
	crand "crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"os"

	"github.com/h0rn3t/uacrypto/pki"
)

// The key store of the UAPKI tests (library/test/data/test-diia.p12), its
// password and the id of its key agreement key, as decrypt.json there names them.
const (
	uapkiPassword = "testpassword"
	uapkiKeyID    = "6B1B77C0D1A1B60473A98DD6D4FE5302742AEDE101DAA21F2C83A67CCDEDB782"
)

// uapkiContentLengths cross the 32-byte block and segment of Kalyna-256 CFB.
var uapkiContentLengths = []int{0, 1, 31, 32, 33, 64, 100, 1000}

func b64(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return base64.StdEncoding.EncodeToString(b)
}

func unb64(s string) ([]byte, error) {
	if s == "-" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// uapkiEnvelopeGen writes, for parity/uapki/cms.c, the key store and the
// recipient certificate of the UAPKI tests and the envelopes
// EncryptEnvelopedDataKalyna writes for that recipient, every value base64:
//
//	S <PKCS#12> <password> <key id>
//	R <recipient certificate> <its IssuerAndSerialNumber>
//	E <content> <envelope>
func uapkiEnvelopeGen(p12, cer, path string) error {
	store, err := os.ReadFile(p12) //nolint:gosec // G703: the operator names the file on the command line
	if err != nil {
		return err
	}
	cert, err := readCertificate(cer)
	if err != nil {
		return err
	}
	id, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber})
	if err != nil {
		return err
	}
	w := new(bytes.Buffer)
	fmt.Fprintln(w, "S", b64(store), uapkiPassword, uapkiKeyID)
	fmt.Fprintln(w, "R", b64(cert.Raw), b64(id))
	for _, n := range uapkiContentLengths {
		content := make([]byte, n)
		_, _ = crand.Read(content) // crypto/rand.Read never fails
		env, err := pki.EncryptEnvelopedDataKalyna(crand.Reader, content, []*x509.Certificate{cert})
		if err != nil {
			return err
		}
		fmt.Fprintln(w, "E", b64(content), b64(env))
	}
	return os.WriteFile(path, w.Bytes(), 0o600) //nolint:gosec // G703: the operator names the file on the command line
}

// uapkiEnvelopeCheck decrypts with uacrypto the envelopes UAPKI wrote for the
// recipient of the UAPKI tests, one line each:
//
//	U <KDF OID> <content> <envelope>
func uapkiEnvelopeCheck(p12, cer, uapki string, out io.Writer) error {
	der, err := os.ReadFile(p12) //nolint:gosec // G703: the operator names the file on the command line
	if err != nil {
		return err
	}
	store, err := pki.DecodePFX(der, uapkiPassword)
	if err != nil {
		return err
	}
	cert, err := readCertificate(cer)
	if err != nil {
		return err
	}
	key, err := store.KeyFor(cert)
	if err != nil {
		return err
	}
	lines, err := readFields(uapki)
	if err != nil {
		return err
	}
	ok, kdfs := 0, map[string]bool{}
	for i, f := range lines {
		if len(f) != 4 || f[0] != "U" {
			return fmt.Errorf("%s: bad line %d", uapki, i+1)
		}
		kdfs[f[1]] = true
		content, err := unb64(f[2])
		if err != nil {
			return err
		}
		env, err := unb64(f[3])
		if err != nil {
			return err
		}
		got, err := pki.DecryptEnvelopedData(env, key, cert, nil)
		if err != nil || !bytes.Equal(got, content) {
			_, _ = fmt.Fprintf(os.Stderr, "MISMATCH UAPKI envelope %d (KDF %s): %v\n", i+1, f[1], err) // the count below reports the failure
			continue
		}
		ok++
	}
	_, err = fmt.Fprintf(out, "uacrypto %-32s %4d ok %d mismatch\n", "decrypt UAPKI envelope", ok, len(lines)-ok)
	if ok != len(lines) || len(kdfs) != 2 {
		return fmt.Errorf("%d of %d UAPKI envelopes did not decrypt, %d KDFs of 2", len(lines)-ok, len(lines), len(kdfs))
	}
	return err
}

func readCertificate(path string) (*x509.Certificate, error) {
	der, err := os.ReadFile(path) //nolint:gosec // G703: the operator names the file on the command line
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
