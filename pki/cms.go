package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// A Signer is a signer of a SignedData whose signature VerifySignedData verified.
type Signer struct {
	Certificate *x509.Certificate
	// SigningTime is the signingTime attribute, zero when absent. It is what
	// the signer claims; only TimeStamp proves a time.
	SigningTime time.Time
	// TimeStamp is the verified signatureTimeStampToken of a CAdES-T
	// signature, nil when the signature has none.
	TimeStamp *TimeStamp
	// Chain and OCSP are the validation data of a CAdES-X Long signature,
	// nil when the signature has none: the path from Certificate to a
	// self-signed root, and for every certificate in it but the root the
	// verified OCSP response about it, OCSP[i] about Chain[i], nil when the
	// signature holds none. IIT stores the response about the signer
	// certificate only, or with "full CA data" about the CAs too. The
	// statuses and times of the responses are for the caller to judge.
	Chain []*x509.Certificate
	OCSP  []*OCSPResponse
	// ArchiveTimeStamps are the verified ArchiveTimeStamp properties of an
	// XAdES-B-LTA signature in the order of the signature, nil when it has
	// none. VerifyXAdES alone fills them.
	ArchiveTimeStamps []*TimeStamp
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue // IssuerAndSerialNumber or [0] SubjectKeyIdentifier
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// signedData keeps the parts it does not change as raw DER, so that a parsed
// SignedData marshals back to the same bytes.
type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	Encap            asn1.RawValue // EncapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

// parseSignedData reads a ContentInfo holding a SignedData in DER or BER.
func parseSignedData(der []byte) (*signedData, error) {
	der, err := toDER(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// encoding/asn1 keeps the [0] EXPLICIT wrapper in a RawValue: Bytes is the inner value
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if err := unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("%w: ContentInfo: %w", ErrMalformed, err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("%w: content type %v is not SignedData", ErrMalformed, ci.ContentType)
	}
	sd := new(signedData)
	if err := unmarshal(ci.Content.Bytes, sd); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return sd, nil
}

// marshal returns sd in a ContentInfo.
func (sd *signedData) marshal() ([]byte, error) {
	inner, err := asn1.Marshal(*sd)
	if err != nil {
		return nil, fmt.Errorf("pki: SignedData: %w", err)
	}
	return asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
}

// VerifySignedData verifies a CMS SignedData (RFC 5652) whose signers use
// DSTU 4145, as IIT-compatible software, Ukrainian TSAs and Bouncy Castle
// write it. It reads DER and the BER the IIT library reads, so that the two
// accept the same signatures: indefinite and non-minimal lengths down to the
// seventh level of nesting (ContentInfo is the first), DER below, and the
// content in one OCTET STRING, not in chunks; other BER is ErrMalformed.
// Every SignerInfo must verify, and so must the signature time-stamp of a
// CAdES-T signer and the validation data of a CAdES-X Long one. When the SignedData carries no content, detached is the signed
// content; otherwise detached must be nil. The signer certificate is sought in SignedData,
// certs and the signer's own certificate-values. TSA and OCSP certificates
// can also come from the token or response. IIT leaves the TSA
// and responder certificates out, so pass the CA certificates
// (CACertificates.p7b of the ЦЗО) to verify its CAdES-T and CAdES-X Long.
//
// VerifySignedData returns the content and the signers in SignerInfo order. It
// checks signatures only: check the signer and TSA certificates against the
// trusted CAs with VerifyCertificate and their status with CheckRevocation.
// Input that is not a SignedData with signers is ErrMalformed, a signer whose
// certificate is nowhere is ErrCertificateNotFound, and a signature or
// message digest that does not match is ErrInvalidSignature. When
// SigningCertificate or SigningCertificateV2 is present, its first reference must match the certificate used to verify the
// signature, including its issuer and serial number when specified.
func VerifySignedData(der, detached []byte, certs []*x509.Certificate) (content []byte, signers []Signer, err error) {
	return verifyIITSignedData(der, detached, nil, certs)
}

// VerifySignedDataDigest verifies a CMS SignedData that carries no content
// against the digest of that content, as VerifyHash of the IIT library does,
// for content too large to pass whole or kept elsewhere. It checks what
// VerifySignedData checks, with the same errors, and returns the signers in
// SignerInfo order; a SignedData that carries its content is an error.
//
// The digest is compared with the messageDigest attribute as it is, and a
// signer without signed attributes must have signed the digest itself. The
// signature proves only that the signer signed this digest: compute it from
// the content you hold. For a signature that other verifiers accept over the
// content, the digest is in the digest algorithm of the signature: GOST 34.311
// with the DKE of the signer's key, or Kupyna. A signing tool given another
// digest of the same length, such as SHA-256, signs it under DSTU 4145 with
// GOST 34.311 all the same: such a signature verifies here with that digest,
// and not over the content.
func VerifySignedDataDigest(der, digest []byte, certs []*x509.Certificate) ([]Signer, error) {
	if len(digest) == 0 {
		return nil, errors.New("pki: VerifySignedDataDigest of an empty digest")
	}
	_, signers, err := verifyIITSignedData(der, nil, digest, certs)
	return signers, err
}

// verifyIITSignedData is verifySignedData of the BER forms the IIT library reads.
func verifyIITSignedData(der, detached, digest []byte, certs []*x509.Certificate) ([]byte, []Signer, error) {
	if err := checkIITForms(der); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	_, content, signers, err := verifySignedData(der, detached, digest, certs)
	return content, signers, err
}

// verifySignedData is VerifySignedData that also returns the content type. A
// non-nil digest stands for the detached content, as in VerifySignedDataDigest.
func verifySignedData(der, detached, digest []byte, certs []*x509.Certificate) (asn1.ObjectIdentifier, []byte, []Signer, error) {
	sd, err := parseSignedData(der)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sd.SignerInfos) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: no signers", ErrMalformed)
	}
	var encap struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"optional,explicit,tag:0"`
	}
	if err := unmarshal(sd.Encap.FullBytes, &encap); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: EncapsulatedContentInfo: %w", ErrMalformed, err)
	}

	var content []byte
	attached := encap.Content.FullBytes != nil
	switch {
	case attached && (detached != nil || digest != nil):
		return nil, nil, nil, errors.New("pki: SignedData carries its content, but detached content or its digest was given")
	case !attached && detached == nil && digest == nil:
		return nil, nil, nil, errors.New("pki: SignedData carries no content and no detached content was given")
	case attached:
		if err := unmarshal(encap.Content.Bytes, &content); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: eContent: %w", ErrMalformed, err)
		}
	default:
		content = detached
	}

	pool, err := sd.certificates()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	pool = append(pool, certs...)

	signers := make([]Signer, 0, len(sd.SignerInfos))
	for i, si := range sd.SignerInfos {
		match, err := certificateMatcher(si.SID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: signer %d: %w", ErrMalformed, i, err)
		}
		attrs, err := parseAttributes(si.UnsignedAttrs)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("pki: signer %d unsigned attributes: %w", i, err)
		}
		long, err := parseLongTermData(attrs)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("pki: signer %d validation data: %w", i, err)
		}
		// Unsigned certificate-values supply candidates only for this SignerInfo.
		candidates := append(slices.Clip(pool), long.certs...)
		// several certificates can carry the SID, as a renewed certificate of
		// the same key does: the signature and its ESS reference pick the one
		var signer Signer
		err = ErrCertificateNotFound
		for _, cert := range candidates {
			if !match(cert) {
				continue
			}
			if signer, err = verifySignerInfo(si, encap.Type, content, digest, cert); !errors.Is(err, ErrInvalidSignature) {
				break
			}
		}
		if err == nil {
			err = signer.verifyUnsigned(si.Signature, attrs, long, candidates)
		}
		if err != nil && signer.Certificate == nil {
			return nil, nil, nil, fmt.Errorf("pki: signer %d: %w", i, err)
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("pki: signer %d (%s): %w", i, signer.Certificate.Subject, err)
		}
		signers = append(signers, signer)
	}
	return encap.Type, content, signers, nil
}

// certificates returns the X.509 certificates of sd.
func (sd *signedData) certificates() ([]*x509.Certificate, error) {
	return certificateSet(sd.Certificates.Bytes)
}

// certificateSet returns the X.509 certificates in the content of a
// CertificateSet, of SignedData or of the OriginatorInfo of EnvelopedData.
func certificateSet(set []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := set; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return nil, fmt.Errorf("pki: certificates: %w", err)
		}
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			continue // attribute and other certificate formats
		}
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("pki: certificate: %w", err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// findCertificate returns the certificate of pool that id names: an
// IssuerAndSerialNumber or a [0] SubjectKeyIdentifier, as in a SignerInfo and
// the originator of a KeyAgreeRecipientInfo.
func findCertificate(id asn1.RawValue, pool []*x509.Certificate) (*x509.Certificate, error) {
	match, err := certificateMatcher(id)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(pool, match); i >= 0 {
		return pool[i], nil
	}
	return nil, ErrCertificateNotFound
}

// certificateMatcher reports whether a certificate is the one id names, as
// findCertificate describes.
func certificateMatcher(id asn1.RawValue) (func(*x509.Certificate) bool, error) {
	if id.Class == asn1.ClassContextSpecific && id.Tag == 0 {
		return func(c *x509.Certificate) bool { return bytes.Equal(c.SubjectKeyId, id.Bytes) }, nil
	}
	var ias struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	if err := unmarshal(id.FullBytes, &ias); err != nil {
		return nil, fmt.Errorf("certificate identifier: %w", err)
	}
	return func(c *x509.Certificate) bool {
		return bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.Serial) == 0
	}, nil
}

// verifySignerInfo checks the signed attributes and signature with cert.
func verifySignerInfo(si signerInfo, contentType asn1.ObjectIdentifier, content, contentDigest []byte, cert *x509.Certificate) (Signer, error) {
	signer := Signer{Certificate: cert}
	key, err := ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return signer, err
	}
	_, littleEndian, err := signatureScheme(si.SignatureAlgorithm.Algorithm)
	if err != nil {
		return signer, err
	}
	h, err := newHash(si.DigestAlgorithm.Algorithm, key.DKE)
	if err != nil {
		return signer, err
	}
	if contentDigest == nil {
		h.Write(content)
		contentDigest = h.Sum(nil)
		h.Reset()
	}

	digest := contentDigest
	if si.SignedAttrs.FullBytes != nil {
		// the signature covers the attributes with their universal SET tag (RFC 5652, 5.4)
		signed := append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...)
		if signer.SigningTime, err = checkSignedAttrs(signed, contentType, contentDigest, cert); err != nil {
			return signer, err
		}
		h.Write(signed)
		digest = h.Sum(nil)
	}

	// IIT writes r||s itself; the Bouncy Castle JCA wraps it in a DER OCTET STRING
	var inner []byte
	if unmarshal(si.Signature, &inner) != nil || key.verify(digest, inner, littleEndian) != nil {
		if err := key.verify(digest, si.Signature, littleEndian); err != nil {
			return signer, err
		}
	}

	return signer, nil
}

func (signer *Signer) verifyUnsigned(signature []byte, attrs []attribute, long longTermData, pool []*x509.Certificate) error {
	var err error
	if i := slices.IndexFunc(attrs, func(a attribute) bool { return a.Type.Equal(oidSignatureTimeStamp) }); i >= 0 {
		var token asn1.RawValue // the first of the attribute's tokens
		if _, err := asn1.Unmarshal(attrs[i].Values.Bytes, &token); err != nil {
			return fmt.Errorf("signature time-stamp: %w", err)
		}
		if signer.TimeStamp, _, err = verifyTimeStamp(token.FullBytes, signature, pool); err != nil {
			return fmt.Errorf("signature time-stamp: %w", err)
		}
	}
	if signer.Chain, signer.OCSP, err = long.verify(signer.Certificate, pool); err != nil {
		return fmt.Errorf("validation data: %w", err)
	}
	return nil
}

// setUnsignedAttrs replaces the unsigned attributes of si with attrs.
func (si *signerInfo) setUnsignedAttrs(attrs []attribute) error {
	set, err := asn1.MarshalWithParams(attrs, "set")
	if err != nil {
		return fmt.Errorf("pki: unsigned attributes: %w", err)
	}
	si.UnsignedAttrs = asn1.RawValue{FullBytes: append([]byte{0xa1}, set[1:]...)} // [1] IMPLICIT SET
	return nil
}

// parseAttributes reads a SET OF Attribute under any tag; an empty value has none.
func parseAttributes(set asn1.RawValue) ([]attribute, error) {
	if set.FullBytes == nil {
		return nil, nil
	}
	var attrs []attribute
	rest, err := asn1.UnmarshalWithParams(append([]byte{0x31}, set.FullBytes[1:]...), &attrs, "set")
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data")
	}
	return attrs, nil
}

// checkSignedAttrs checks that the signed attributes name the content type
// and carry the message digest of the content, each exactly once, and returns
// the signing time when there is one. ESS references must bind cert.
func checkSignedAttrs(set []byte, contentType asn1.ObjectIdentifier, digest []byte, cert *x509.Certificate) (time.Time, error) {
	attrs, err := parseAttributes(asn1.RawValue{FullBytes: set})
	if err != nil {
		return time.Time{}, fmt.Errorf("signed attributes: %w", err)
	}
	value := func(oid asn1.ObjectIdentifier, v any) (bool, error) {
		i := slices.IndexFunc(attrs, func(a attribute) bool { return a.Type.Equal(oid) })
		if i < 0 {
			return false, nil
		}
		if slices.ContainsFunc(attrs[i+1:], func(a attribute) bool { return a.Type.Equal(oid) }) {
			return true, fmt.Errorf("duplicate signed attribute %v", oid)
		}
		if err := unmarshal(attrs[i].Values.Bytes, v); err != nil {
			return true, fmt.Errorf("signed attribute %v: %w", oid, err)
		}
		return true, nil
	}

	var ct asn1.ObjectIdentifier
	if ok, err := value(oidContentType, &ct); err != nil || !ok {
		return time.Time{}, errors.Join(err, errors.New("signed attribute contentType is missing"))
	}
	if !ct.Equal(contentType) {
		return time.Time{}, fmt.Errorf("signed content type %v, but the content is %v", ct, contentType)
	}
	var md []byte
	if ok, err := value(oidMessageDigest, &md); err != nil || !ok {
		return time.Time{}, errors.Join(err, errors.New("signed attribute messageDigest is missing"))
	}
	if !bytes.Equal(md, digest) {
		return time.Time{}, fmt.Errorf("message digest: %w", ErrInvalidSignature)
	}
	var signingTime time.Time
	if _, err := value(oidSigningTime, &signingTime); err != nil {
		return time.Time{}, err
	}
	if err := checkSigningCertificate(attrs, cert); err != nil {
		return time.Time{}, err
	}
	return signingTime, nil
}

// checkSigningCertificate validates both ESS attribute versions when present (RFC 5035).
func checkSigningCertificate(attrs []attribute, cert *x509.Certificate) error {
	for i, a := range attrs {
		v1 := a.Type.Equal(oidSigningCert)
		if !v1 && !a.Type.Equal(oidSigningCertV2) {
			continue
		}
		if slices.ContainsFunc(attrs[i+1:], func(other attribute) bool { return other.Type.Equal(a.Type) }) {
			return fmt.Errorf("duplicate signing certificate attribute %v", a.Type)
		}
		var refs struct {
			Certs    []asn1.RawValue
			Policies asn1.RawValue `asn1:"optional"`
		}
		if err := unmarshal(a.Values.Bytes, &refs); err != nil {
			return fmt.Errorf("signing certificate attribute: %w", err)
		}
		if len(refs.Certs) == 0 {
			return errors.New("signing certificate attribute has no certificate references")
		}
		var ref struct {
			Hash         pkix.AlgorithmIdentifier `asn1:"optional"`
			Digest       []byte
			IssuerSerial asn1.RawValue `asn1:"optional"`
		}
		if err := unmarshal(refs.Certs[0].FullBytes, &ref); err != nil {
			return fmt.Errorf("signing certificate reference: %w", err)
		}
		alg := ref.Hash.Algorithm
		if v1 {
			if alg != nil {
				return errors.New("SigningCertificate v1 must not name a hash algorithm")
			}
			alg = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26} // SHA-1
		} else if alg == nil {
			alg = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1} // SHA-256 DEFAULT
		}
		// certIDHash takes MD5 for OCSP lookups; a binding needs collision resistance
		if alg.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}) {
			return fmt.Errorf("signing certificate reference hashed with MD5: %w", x509.ErrUnsupportedAlgorithm)
		}
		h, err := certIDHash(alg)
		if err != nil {
			return err
		}
		h.Write(cert.Raw)
		if !bytes.Equal(h.Sum(nil), ref.Digest) {
			return fmt.Errorf("signing certificate digest: %w", ErrInvalidSignature)
		}
		if ref.IssuerSerial.FullBytes != nil {
			var id issuerSerial
			if err := unmarshal(ref.IssuerSerial.FullBytes, &id); err != nil {
				return fmt.Errorf("signing certificate issuerSerial: %w", err)
			}
			nameMatches := slices.ContainsFunc(id.Issuer, func(name asn1.RawValue) bool {
				return name.Class == asn1.ClassContextSpecific && name.Tag == 4 && bytes.Equal(name.Bytes, cert.RawIssuer)
			})
			if id.Serial == nil || id.Serial.Cmp(cert.SerialNumber) != 0 || !nameMatches {
				return fmt.Errorf("signing certificate issuerSerial: %w", ErrInvalidSignature)
			}
		}
	}
	return nil
}

// issuerSerial is the IssuerSerial of RFC 5035 that names a certificate.
type issuerSerial struct {
	Issuer []asn1.RawValue // GeneralNames with one directoryName
	Serial *big.Int
}

func newIssuerSerial(cert *x509.Certificate) issuerSerial {
	return issuerSerial{
		Issuer: []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: cert.RawIssuer}},
		Serial: cert.SerialNumber,
	}
}

// SignOptions select how SignData signs.
type SignOptions struct {
	Detached  bool // leave the content out of the SignedData, as in a .p7s next to the file
	GOST34311 bool // hash with GOST 34.311-95 instead of Kupyna-256
}

// SignData signs content with key and returns a DER CMS SignedData in the
// CAdES-BES form of Ukrainian qualified tools: the content type data, the
// certificate cert of key, and a signer identified by issuer and serial
// number with the signed attributes contentType, signingTime (now),
// messageDigest and signingCertificateV2. The hash is Kupyna-256 unless
// opts.GOST34311 is set; GOST 34.311 hashes the content and the attributes
// with the DKE of cert. The signature value is r||s little-endian. random,
// normally crypto/rand.Reader, provides the per-signature secret.
// AddSignatureTimeStamp turns the result into CAdES-T.
//
// SignData fails if key does not belong to cert.
func SignData(random io.Reader, content []byte, key *dstu4145.PrivateKey, cert *x509.Certificate, opts SignOptions) ([]byte, error) {
	sd, err := signContent(random, oidData, content, key, cert, opts, true)
	if err != nil {
		return nil, err
	}
	return sd.marshal()
}

// signContent is SignData for any content type, before marshalling; without
// signingTime the signed attributes leave it out, as PAdES requires.
func signContent(random io.Reader, contentType asn1.ObjectIdentifier, content []byte, key *dstu4145.PrivateKey, cert *x509.Certificate, opts SignOptions, signingTime bool) (*signedData, error) {
	pub, err := ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	if !pub.belongsTo(key) {
		return nil, errors.New("pki: the private key does not belong to the certificate")
	}
	digestAlg, signatureAlg := oidKupyna256, oidDSTU4145Kupyna256
	if opts.GOST34311 {
		digestAlg, signatureAlg = oidGOST34311, oidDSTU4145LE
	}
	digest := func(data []byte, dke dstu9311.Sbox) ([]byte, error) {
		h, err := newHash(digestAlg, dke)
		if err != nil {
			return nil, err
		}
		h.Write(data)
		return h.Sum(nil), nil
	}

	contentDigest, err := digest(content, pub.DKE)
	if err != nil {
		return nil, err
	}
	// Ukrainian tools hash the certificate with ДКЕ №1 whatever the key's DKE
	certHash, err := digest(cert.Raw, dstu9311.DKE1())
	if err != nil {
		return nil, err
	}
	type essCertIDv2 struct {
		Hash         pkix.AlgorithmIdentifier
		CertHash     []byte
		IssuerSerial issuerSerial
	}
	signingCert := struct{ Certs []essCertIDv2 }{[]essCertIDv2{{
		Hash:         pkix.AlgorithmIdentifier{Algorithm: digestAlg},
		CertHash:     certHash,
		IssuerSerial: newIssuerSerial(cert),
	}}}

	var attrs []attribute
	for _, a := range []struct {
		oid   asn1.ObjectIdentifier
		value any
	}{
		{oidContentType, contentType},
		{oidSigningTime, time.Now().UTC().Truncate(time.Second)},
		{oidMessageDigest, contentDigest},
		{oidSigningCertV2, signingCert},
	} {
		if a.oid.Equal(oidSigningTime) && !signingTime {
			continue
		}
		v, err := asn1.Marshal(a.value)
		if err != nil {
			return nil, fmt.Errorf("pki: signed attribute %v: %w", a.oid, err)
		}
		attrs = append(attrs, attribute{Type: a.oid, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: v}})
	}
	signedAttrs, err := asn1.MarshalWithParams(attrs, "set")
	if err != nil {
		return nil, fmt.Errorf("pki: signed attributes: %w", err)
	}

	attrsDigest, err := digest(signedAttrs, pub.DKE)
	if err != nil {
		return nil, err
	}
	r, sv, err := dstu4145.Sign(random, key, attrsDigest)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	sid, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber})
	if err != nil {
		return nil, fmt.Errorf("pki: certificate identifier: %w", err)
	}

	encap := struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"optional,explicit,tag:0"`
	}{Type: contentType}
	if !opts.Detached {
		encap.Content = content
	}
	rawEncap, err := asn1.Marshal(encap)
	if err != nil {
		return nil, fmt.Errorf("pki: EncapsulatedContentInfo: %w", err)
	}
	rawDigestAlgs, err := asn1.MarshalWithParams([]pkix.AlgorithmIdentifier{{Algorithm: digestAlg}}, "set")
	if err != nil {
		return nil, fmt.Errorf("pki: digest algorithms: %w", err)
	}
	version := 1
	if !contentType.Equal(oidData) {
		version = 3 // RFC 5652, 5.1
	}
	sd := signedData{
		Version:          version,
		DigestAlgorithms: asn1.RawValue{FullBytes: rawDigestAlgs},
		Encap:            asn1.RawValue{FullBytes: rawEncap},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert.Raw},
		SignerInfos: []signerInfo{{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: sid},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: digestAlg},
			SignedAttrs:        asn1.RawValue{FullBytes: append([]byte{0xa0}, signedAttrs[1:]...)}, // [0] IMPLICIT SET
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: signatureAlg},
			Signature:          dstu4145.MarshalSignature(key.Public().Curve(), r, sv),
		}},
	}
	return &sd, nil
}
