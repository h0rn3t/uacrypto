// Package pki reads DSTU 4145 keys and checks DSTU 4145 signatures in
// Ukrainian X.509 certificates and CMS SignedData. Certificates, CRLs, OCSP
// and CMS also work with ECDSA and RSA keys, see [SignatureProfile].
//
// crypto/x509 parses these certificates but leaves their public keys and
// signatures unknown. ParsePublicKey reads the key from
// Certificate.RawSubjectPublicKeyInfo, and CheckCertificateSignature checks the
// signature of a certificate parsed by crypto/x509, the way Bouncy Castle and
// the IIT library do; ParseSubjectAttributes reads the subject's РНОКПП and
// ЄДРПОУ codes. VerifySignedData checks CMS SignedData: signed files
// (.p7s) and time-stamp tokens. VerifyCertificate checks the path of a signer
// or TSA certificate to trusted CAs at the time of a signature, and
// CheckRevocation the status of the signer certificate by OCSP. OCSPClient
// and ParseOCSPResponse check the revocation status of a certificate,
// ParseRevocationList and RevocationStatus
// check it by full and delta CRLs, and AddValidationData stores the
// statuses in a signature as CAdES-X Long.
//
// For a CA, CreateCertificate issues certificates from crypto/x509
// templates, ParseCertificateRequest checks PKCS#10 requests,
// CreateRevocationList issues CRLs,
// CreateOCSPResponse and CreateTimeStampResponse answer what
// ParseOCSPRequest and ParseTimeStampRequest read, MarshalName and
// MarshalSubjectAttributes write the subject's name and codes,
// MarshalAuthorityKeyIdentifier, MarshalSubjectInfoAccess and
// OCSPResponderExtensions the extensions crypto/x509 does not build, and the PKCS#8 and .p7b
// functions store keys and certificate bundles as Bouncy Castle and the ЦЗО
// do.
//
// For key files, DecodePFX and EncodePFX read and write PKCS#12 as IIT and
// cryptonite do, and DecryptPKCS8PrivateKey and EncryptPKCS8PrivateKey
// protect a PKCS#8 key with a password the same way.
//
// For envelopes, [EncryptEnvelopedData] writes CMS EnvelopedData as IIT,
// cryptonite and jkurwa do. [EncryptEnvelopedDataKalyna] writes the UAPKI
// Kupyna-256 and Kalyna-256/256-CFB profile. [DecryptEnvelopedData] reads both.
//
// Supported keys use the OID dstu4145le (1.2.804.2.1.1.1.1.3.1.1) or
// dstu4145be (1.2.804.2.1.1.1.1.3.1.1.1.1) with one of the ten named curves,
// given by OID or by explicit parameters, and an optional DKE, or the OIDs
// 1.2.804.2.1.1.1.1.3.1.2 and 1.2.804.2.1.1.1.1.3.1.2.1.1 with one of the
// five curves over an optimal normal basis. Supported DSTU
// signatures are with GOST 34.311-95 (the OIDs of the keys), with
// Kupyna-256 (1.2.804.2.1.1.1.1.3.6.1.1) and with Kupyna-512
// (1.2.804.2.1.1.1.1.3.6.3.1).
package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"slices"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/gost34311"
	"github.com/h0rn3t/uacrypto/kupyna"
)

// Errors a verifier tells apart with errors.Is to name why it refuses a
// signature.
var (
	// ErrInvalidSignature is returned when a well-formed signature does not verify.
	ErrInvalidSignature = errors.New("pki: invalid signature")

	// ErrMalformed is returned when the input is not a CMS SignedData:
	// neither DER nor BER, another content type, or no signers.
	ErrMalformed = errors.New("pki: malformed SignedData")

	// ErrCertificateNotFound is returned when the certificate of a signer is
	// neither in the SignedData nor among the certificates passed in.
	ErrCertificateNotFound = errors.New("pki: signer certificate not found")

	// ErrUntrusted is returned when no certificate path leads to a trusted
	// root, a certificate of the path may not do what it does, or the CA does
	// not know the certificate (OCSPUnknown).
	ErrUntrusted = errors.New("pki: certificate not trusted")

	// ErrExpired is returned when a certificate was not valid at the time
	// that matters, the time of the signature.
	ErrExpired = errors.New("pki: certificate not valid at the time")

	// ErrRevoked is returned when a certificate was revoked at the time that
	// matters.
	ErrRevoked = errors.New("pki: certificate revoked")

	// ErrRevocationUnavailable is returned when the revocation status of a
	// certificate cannot be learnt: no fresh OCSP response is at hand and the
	// OCSP responder is not asked, fails or answers too old a status.
	ErrRevocationUnavailable = errors.New("pki: revocation status unavailable")
)

var (
	oidDSTU4145LE        = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 1}
	oidDSTU4145BE        = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 1, 1, 1}
	oidNamedCurves       = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 1, 2}
	oidDSTU4145LEONB     = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2}
	oidDSTU4145BEONB     = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2, 1, 1}
	oidNamedCurvesONB    = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2, 2}
	oidDSTU4145Kupyna256 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 6, 1, 1}
	oidDSTU4145Kupyna512 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 6, 3, 1}

	// Digest algorithms, UAObjectIdentifiers in Bouncy Castle.
	oidGOST34311 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 2, 1}
	oidKupyna256 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 2, 2, 1}
	oidKupyna384 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 2, 2, 2}
	oidKupyna512 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 2, 2, 3}
)

// A PublicKey is a DSTU 4145 key from a certificate with the S-box that
// GOST 34.311 uses to hash what the key signs.
type PublicKey struct {
	Key *dstu4145.PublicKey
	DKE dstu9311.Sbox // from the key parameters, ДКЕ №1 when they omit it
}

// ParsePublicKey parses a DER SubjectPublicKeyInfo with a DSTU 4145 key. A
// key of another algorithm is an error wrapping x509.ErrUnsupportedAlgorithm.
func ParsePublicKey(der []byte) (*PublicKey, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if err := unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("pki: SubjectPublicKeyInfo: %w", err)
	}
	littleEndian, onb, ok := dstuKeyAlgorithm(spki.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("pki: public key algorithm %v: %w", spki.Algorithm.Algorithm, x509.ErrUnsupportedAlgorithm)
	}

	var params struct {
		Curve asn1.RawValue // namedCurve OID or DSTU4145ECBinary
		DKE   []byte        `asn1:"optional"`
	}
	if err := unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("pki: DSTU 4145 parameters: %w", err)
	}
	curve, err := parseCurve(params.Curve.FullBytes, littleEndian, onb)
	if err != nil {
		return nil, err
	}
	dke := dstu9311.DKE1()
	if params.DKE != nil {
		if dke, err = dstu9311.UnpackDKE(params.DKE); err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
	}

	var point []byte
	if err := unmarshal(spki.PublicKey.RightAlign(), &point); err != nil {
		return nil, fmt.Errorf("pki: public key: %w", err)
	}
	if littleEndian {
		slices.Reverse(point)
	}
	key, err := dstu4145.ParsePublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	return &PublicKey{Key: key, DKE: dke}, nil
}

// dstuKeyAlgorithm reports the byte order and the basis that the DSTU 4145
// key algorithm alg names; ok is false for another algorithm.
func dstuKeyAlgorithm(alg asn1.ObjectIdentifier) (littleEndian, onb, ok bool) {
	switch {
	case alg.Equal(oidDSTU4145LE):
		return true, false, true
	case alg.Equal(oidDSTU4145BE):
		return false, false, true
	case alg.Equal(oidDSTU4145LEONB):
		return true, true, true
	case alg.Equal(oidDSTU4145BEONB):
		return false, true, true
	}
	return false, false, false
}

// dstuKeyOID is the inverse of dstuKeyAlgorithm for a key on c.
func dstuKeyOID(c *dstu4145.Curve, littleEndian bool) asn1.ObjectIdentifier {
	switch {
	case c.IsONB() && littleEndian:
		return oidDSTU4145LEONB
	case c.IsONB():
		return oidDSTU4145BEONB
	case littleEndian:
		return oidDSTU4145LE
	}
	return oidDSTU4145BE
}

// parseCurve reads the curve of DSTU4145Params: a named curve OID or
// DSTU4145ECBinary, whose b and base point are reversed for dstu4145le. onb
// is the basis the key algorithm names; a curve of the other one is an error.
func parseCurve(der []byte, littleEndian, onb bool) (*dstu4145.Curve, error) {
	var oid asn1.ObjectIdentifier
	if unmarshal(der, &oid) == nil {
		arc, named := oidNamedCurves, dstu4145.NamedCurve
		if onb {
			arc, named = oidNamedCurvesONB, dstu4145.NamedCurveONB
		}
		if len(oid) != len(arc)+1 || !slices.Equal(oid[:len(arc)], arc) {
			return nil, fmt.Errorf("pki: curve %v: %w", oid, x509.ErrUnsupportedAlgorithm)
		}
		return named(oid[len(oid)-1])
	}

	var ec struct {
		Version int `asn1:"optional,explicit,default:0,tag:0"`
		Field   struct {
			M int
			K asn1.RawValue // INTEGER for a trinomial, SEQUENCE of three for a pentanomial
		}
		A int
		B []byte
		N *big.Int
		G []byte
	}
	if err := unmarshal(der, &ec); err != nil {
		return nil, fmt.Errorf("pki: DSTU 4145 curve: %w", err)
	}
	var k []int
	var k1 int
	if unmarshal(ec.Field.K.FullBytes, &k1) == nil {
		k = []int{k1}
	} else {
		var k3 struct{ K1, K2, K3 int }
		if err := unmarshal(ec.Field.K.FullBytes, &k3); err != nil {
			return nil, fmt.Errorf("pki: DSTU 4145 field polynomial: %w", err)
		}
		k = []int{k3.K1, k3.K2, k3.K3}
	}
	if littleEndian {
		slices.Reverse(ec.B)
		slices.Reverse(ec.G)
	}
	curve, err := dstu4145.CurveFromParams(dstu4145.CurveParams{
		M: ec.Field.M, K: k, A: ec.A, B: new(big.Int).SetBytes(ec.B), N: ec.N, G: ec.G, ONB: onb,
	})
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	return curve, nil
}

// marshalCurve returns the explicit parameters of c, DSTU4145ECBinary, as IIT
// writes them in its PKCS#8 keys: b and G little-endian, the default version
// left out. parseCurve reads them back.
func marshalCurve(c *dstu4145.Curve) ([]byte, error) {
	p := c.Params()
	var k any = p.K[0]
	if len(p.K) == 3 {
		k = struct{ K1, K2, K3 int }{p.K[0], p.K[1], p.K[2]}
	}
	kDER, err := asn1.Marshal(k)
	if err != nil {
		return nil, fmt.Errorf("pki: DSTU 4145 field polynomial: %w", err)
	}
	b := p.B.FillBytes(make([]byte, (p.M+7)/8))
	slices.Reverse(b)
	slices.Reverse(p.G)
	type field struct {
		M int
		K asn1.RawValue
	}
	der, err := asn1.Marshal(struct {
		Field field
		A     int
		B     []byte
		N     *big.Int
		G     []byte
	}{field{p.M, asn1.RawValue{FullBytes: kDER}}, p.A, b, p.N, p.G})
	if err != nil {
		return nil, fmt.Errorf("pki: DSTU 4145 curve: %w", err)
	}
	return der, nil
}

// CheckSignature checks that signature is a valid signature of signed by k
// under the signature algorithm alg. The signature is the content of the
// signature BIT STRING: a DER OCTET STRING holding r||s little-endian for
// dstu4145le and Kupyna, s||r big-endian for dstu4145be. A signature that
// does not verify is ErrInvalidSignature; an unknown algorithm wraps
// x509.ErrUnsupportedAlgorithm.
func (k *PublicKey) CheckSignature(alg asn1.ObjectIdentifier, signed, signature []byte) error {
	digestAlg, littleEndian, err := k.signatureScheme(alg)
	if err != nil {
		return err
	}
	h, err := newHash(digestAlg, k.DKE)
	if err != nil {
		return err
	}
	h.Write(signed)
	var sig []byte
	if err := unmarshal(signature, &sig); err != nil {
		return fmt.Errorf("pki: signature: %w", err)
	}
	return k.verify(h.Sum(nil), sig, littleEndian)
}

// signatureScheme returns the digest algorithm and the byte order of the
// DSTU 4145 signature algorithm alg.
func signatureScheme(alg asn1.ObjectIdentifier) (digestAlg asn1.ObjectIdentifier, littleEndian bool, err error) {
	switch {
	case alg.Equal(oidDSTU4145LE), alg.Equal(oidDSTU4145LEONB):
		return oidGOST34311, true, nil
	case alg.Equal(oidDSTU4145BE), alg.Equal(oidDSTU4145BEONB):
		return oidGOST34311, false, nil
	case alg.Equal(oidDSTU4145Kupyna256):
		return oidKupyna256, true, nil
	case alg.Equal(oidDSTU4145Kupyna512):
		return oidKupyna512, true, nil
	}
	return nil, false, fmt.Errorf("pki: signature algorithm %v: %w", alg, x509.ErrUnsupportedAlgorithm)
}

// signatureScheme is the function signatureScheme that also checks the basis:
// an algorithm of a normal basis is an error for a key in the polynomial one.
// The reverse is read: UAPKI signs with a key in a normal basis under
// dstu4145le, as it has no other OID for GOST 34.311, and the key alone gives
// the curve.
func (k *PublicKey) signatureScheme(alg asn1.ObjectIdentifier) (digestAlg asn1.ObjectIdentifier, littleEndian bool, err error) {
	if _, onb, ok := dstuKeyAlgorithm(alg); ok && onb && !k.Key.Curve().IsONB() {
		return nil, false, fmt.Errorf("pki: signature algorithm %v does not fit the basis of the key", alg)
	}
	return signatureScheme(alg)
}

// newHash returns the hash of digest algorithm alg; GOST 34.311 uses dke.
func newHash(alg asn1.ObjectIdentifier, dke dstu9311.Sbox) (hash.Hash, error) {
	switch {
	case alg.Equal(oidGOST34311):
		h, err := gost34311.NewWithSbox(dke)
		if err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
		return h, nil
	case alg.Equal(oidKupyna256):
		return kupyna.New256(), nil
	case alg.Equal(oidKupyna384):
		return kupyna.New384(), nil
	case alg.Equal(oidKupyna512):
		return kupyna.New512(), nil
	}
	return nil, fmt.Errorf("pki: digest algorithm %v: %w", alg, x509.ErrUnsupportedAlgorithm)
}

// verify checks sig, r||s little-endian or s||r big-endian, over digest.
func (k *PublicKey) verify(digest, sig []byte, littleEndian bool) error {
	if !littleEndian {
		sig = slices.Clone(sig)
		slices.Reverse(sig) // s||r big-endian becomes r||s little-endian
	}
	r, s, err := dstu4145.ParseSignature(sig)
	if err != nil {
		return fmt.Errorf("pki: %w", err)
	}
	if !dstu4145.Verify(k.Key, digest, r, s) {
		return ErrInvalidSignature
	}
	return nil
}

// CheckCertificateSignature checks that cert carries a valid signature by the
// key of parent: DSTU 4145, or ECDSA, RSA PKCS #1 v1.5 or RSA-PSS with
// SHA-256, SHA-384 or SHA-512. It does not check validity periods, key usage
// or names: VerifyCertificate builds and checks the path.
func CheckCertificateSignature(cert, parent *x509.Certificate) error {
	return checkSignedBy(cert.Raw, cert.RawTBSCertificate, parent)
}

// checkSignedBy checks the signature of signed, a DER certificate
// or CRL (TBS, signature algorithm, signature), over tbs by the key of parent.
func checkSignedBy(signed, tbs []byte, parent *x509.Certificate) error {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if err := unmarshal(signed, &outer); err != nil {
		return fmt.Errorf("pki: signed data: %w", err)
	}
	return checkDataSignature(parent, outer.Algorithm, tbs, outer.Signature.RightAlign())
}

// CertificateSignatureAlgorithm returns the OID of the algorithm cert is
// signed with, which crypto/x509 reports as UnknownSignatureAlgorithm for
// DSTU 4145: dstu4145le or dstu4145be with GOST 34.311, or DSTU 4145 with
// Kupyna-256 or Kupyna-512.
func CertificateSignatureAlgorithm(cert *x509.Certificate) (asn1.ObjectIdentifier, error) {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if err := unmarshal(cert.Raw, &outer); err != nil {
		return nil, fmt.Errorf("pki: certificate: %w", err)
	}
	return outer.Algorithm.Algorithm, nil
}

// unmarshal parses der into v and rejects trailing data.
func unmarshal(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing data after DER value")
	}
	return nil
}
