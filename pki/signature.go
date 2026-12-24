package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
)

// A SignatureProfile is a signature algorithm together with its digest. The
// functions that take one never choose for the caller: the zero value and a
// profile that does not fit the key are errors.
type SignatureProfile int

// The signature profiles. GOST 34.311 hashes with the DKE of the key;
// RSA-PSS uses MGF1 with the digest of the profile and a salt of its length.
const (
	DSTU4145GOST34311 SignatureProfile = iota + 1
	DSTU4145Kupyna256
	DSTU4145Kupyna512
	ECDSASHA256
	ECDSASHA384
	ECDSASHA512
	RSASHA256 // RSA PKCS #1 v1.5
	RSASHA384
	RSASHA512
	RSAPSSSHA256
	RSAPSSSHA384
	RSAPSSSHA512
)

type signatureFamily int

const (
	familyDSTU signatureFamily = iota
	familyECDSA
	familyRSA
	familyRSAPSS
)

type profileSpec struct {
	name      string
	family    signatureFamily
	digest    asn1.ObjectIdentifier
	signature asn1.ObjectIdentifier // nil for DSTU 4145 with GOST 34.311: the key names it
	hash      crypto.Hash           // 0 for DSTU 4145
}

var (
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

var profileSpecs = [...]profileSpec{
	DSTU4145GOST34311: {"DSTU 4145 with GOST 34.311", familyDSTU, oidGOST34311, nil, 0},
	DSTU4145Kupyna256: {"DSTU 4145 with Kupyna-256", familyDSTU, oidKupyna256, oidDSTU4145Kupyna256, 0},
	DSTU4145Kupyna512: {"DSTU 4145 with Kupyna-512", familyDSTU, oidKupyna512, oidDSTU4145Kupyna512, 0},
	ECDSASHA256:       {"ECDSA with SHA-256", familyECDSA, oidSHA256, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, crypto.SHA256},
	ECDSASHA384:       {"ECDSA with SHA-384", familyECDSA, oidSHA384, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, crypto.SHA384},
	ECDSASHA512:       {"ECDSA with SHA-512", familyECDSA, oidSHA512, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, crypto.SHA512},
	RSASHA256:         {"RSA with SHA-256", familyRSA, oidSHA256, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, crypto.SHA256},
	RSASHA384:         {"RSA with SHA-384", familyRSA, oidSHA384, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, crypto.SHA384},
	RSASHA512:         {"RSA with SHA-512", familyRSA, oidSHA512, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, crypto.SHA512},
	RSAPSSSHA256:      {"RSA-PSS with SHA-256", familyRSAPSS, oidSHA256, oidRSAPSS, crypto.SHA256},
	RSAPSSSHA384:      {"RSA-PSS with SHA-384", familyRSAPSS, oidSHA384, oidRSAPSS, crypto.SHA384},
	RSAPSSSHA512:      {"RSA-PSS with SHA-512", familyRSAPSS, oidSHA512, oidRSAPSS, crypto.SHA512},
}

func (p SignatureProfile) spec() (profileSpec, error) {
	if p <= 0 || int(p) >= len(profileSpecs) {
		return profileSpec{}, fmt.Errorf("pki: signature profile %d: %w", int(p), x509.ErrUnsupportedAlgorithm)
	}
	return profileSpecs[p], nil
}

// String returns the name of the profile.
func (p SignatureProfile) String() string {
	spec, err := p.spec()
	if err != nil {
		return fmt.Sprintf("SignatureProfile(%d)", int(p))
	}
	return spec.name
}

// DigestAlgorithm returns the OID of the digest of p, nil for an unknown
// profile.
func (p SignatureProfile) DigestAlgorithm() asn1.ObjectIdentifier {
	spec, err := p.spec()
	if err != nil {
		return nil
	}
	return append(asn1.ObjectIdentifier(nil), spec.digest...)
}

// A DSTUSigner is a crypto.Signer over a DSTU 4145 key in memory, for the
// functions that also take keys of a provider.
type DSTUSigner struct {
	key *dstu4145.PrivateKey
}

// NewDSTUSigner returns the signer of key.
func NewDSTUSigner(key *dstu4145.PrivateKey) *DSTUSigner { return &DSTUSigner{key} }

// DSTUSignerOpts are the crypto.SignerOpts of a DSTU 4145 signature:
// crypto.Hash has no number for GOST 34.311 and Kupyna, so Profile names the
// digest.
type DSTUSignerOpts struct {
	Profile SignatureProfile
}

// HashFunc returns 0, as crypto.Hash does not know the digest.
func (DSTUSignerOpts) HashFunc() crypto.Hash { return 0 }

// Public returns the *dstu4145.PublicKey of the key.
func (s *DSTUSigner) Public() crypto.PublicKey { return s.key.Public() }

// Sign signs digest, made with the digest algorithm of opts, a
// DSTUSignerOpts, and returns r||s little-endian, each of the byte length of
// the curve order (dstu4145.MarshalSignature). Any crypto.Signer for a
// DSTU 4145 key must return this form.
func (s *DSTUSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	o, ok := opts.(DSTUSignerOpts)
	if !ok {
		return nil, fmt.Errorf("pki: DSTU 4145 signature with options %T, want DSTUSignerOpts", opts)
	}
	spec, err := o.Profile.spec()
	if err != nil {
		return nil, err
	}
	if spec.family != familyDSTU {
		return nil, fmt.Errorf("pki: %v does not fit a DSTU 4145 key", o.Profile)
	}
	h, err := newHash(spec.digest, dstu9311.DKE1())
	if err != nil {
		return nil, err
	}
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("pki: digest of %d bytes for %v, want %d", len(digest), o.Profile, h.Size())
	}
	r, sv, err := dstu4145.Sign(random, s.key, digest)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	return dstu4145.MarshalSignature(s.key.Public().Curve(), r, sv), nil
}

// A ContextSigner is a crypto.Signer that a context can interrupt, as a key
// in a remote service. The functions of the package that take a context call
// SignContext of a signer that has it; a call of a plain crypto.Signer is not
// interrupted, but its result is dropped when the context has ended.
type ContextSigner interface {
	crypto.Signer
	SignContext(ctx context.Context, random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

// newDigest returns the hash of the digest algorithm alg of a signature:
// GOST 34.311 with dke, Kupyna or SHA-2.
func newDigest(alg asn1.ObjectIdentifier, dke dstu9311.Sbox) (hash.Hash, error) {
	switch {
	case alg.Equal(oidSHA256):
		return sha256.New(), nil
	case alg.Equal(oidSHA384):
		return sha512.New384(), nil
	case alg.Equal(oidSHA512):
		return sha512.New(), nil
	}
	return newHash(alg, dke)
}

// parseSignatureKey returns the key in a DER SubjectPublicKeyInfo that checks
// signatures: *PublicKey for DSTU 4145, *ecdsa.PublicKey or *rsa.PublicKey.
func parseSignatureKey(spki []byte) (crypto.PublicKey, error) {
	key, err := ParsePublicKey(spki)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return nil, err
	}
	other, stdErr := x509.ParsePKIXPublicKey(spki)
	if stdErr != nil {
		return nil, err
	}
	switch k := other.(type) {
	case *ecdsa.PublicKey:
		return k, nil
	case *rsa.PublicKey:
		if k.N.BitLen() > 16384 { // a crafted certificate must not cost seconds of arithmetic
			return nil, fmt.Errorf("pki: RSA key of %d bits: %w", k.N.BitLen(), x509.ErrUnsupportedAlgorithm)
		}
		return k, nil
	}
	return nil, err
}

// keyDKE returns the DKE of a DSTU 4145 key; other keys have none and get
// ДКЕ №1, which their digests do not use.
func keyDKE(pub crypto.PublicKey) dstu9311.Sbox {
	if k, ok := pub.(*PublicKey); ok {
		return k.DKE
	}
	return dstu9311.DKE1()
}

// samePublicKey reports whether other, as a crypto.Signer returns it, is the
// key pub of parseSignatureKey.
func samePublicKey(pub, other crypto.PublicKey) bool {
	switch k := pub.(type) {
	case *PublicKey:
		var o *dstu4145.PublicKey
		switch v := other.(type) {
		case *dstu4145.PublicKey:
			o = v
		case *PublicKey:
			if v != nil {
				o = v.Key
			}
		}
		return o != nil && k.Key.Curve() == o.Curve() && bytes.Equal(k.Key.Bytes(), o.Bytes())
	case *ecdsa.PublicKey:
		o, ok := other.(*ecdsa.PublicKey)
		return ok && o != nil && k.Equal(o)
	case *rsa.PublicKey:
		o, ok := other.(*rsa.PublicKey)
		return ok && o != nil && k.Equal(o)
	}
	return false
}

// pssParameters are RSASSA-PSS-params (RFC 4055, 3.1). The defaults of its
// fields are SHA-1, so parsePSSParameters requires the first three.
type pssParameters struct {
	Hash    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MGF     pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	Salt    int                      `asn1:"explicit,tag:2"`
	Trailer int                      `asn1:"optional,explicit,tag:3,default:1"`
}

// noParameters reports whether an algorithm identifier that takes no
// parameters has none or NULL.
func noParameters(alg pkix.AlgorithmIdentifier) bool {
	return len(alg.Parameters.FullBytes) == 0 || bytes.Equal(alg.Parameters.FullBytes, asn1.NullBytes)
}

// parseClassicSignature returns the ECDSA or RSA profile that alg names and,
// for RSA-PSS, the length of the salt. digest is the digest algorithm of a
// SignerInfo, which must be the one of the profile and which the bare
// rsaEncryption identifier of CMS (RFC 3370, 3.2) needs; it is nil in a
// certificate.
func parseClassicSignature(alg pkix.AlgorithmIdentifier, digest *pkix.AlgorithmIdentifier) (profile profileSpec, saltLength int, err error) {
	unsupported := fmt.Errorf("pki: signature algorithm %v: %w", alg.Algorithm, x509.ErrUnsupportedAlgorithm)
	hashAlg := asn1.ObjectIdentifier(nil)
	want := familyRSA
	switch {
	case alg.Algorithm.Equal(oidRSAPSS):
		want = familyRSAPSS
		var p pssParameters
		if err := unmarshal(alg.Parameters.FullBytes, &p); err != nil {
			return profile, 0, fmt.Errorf("pki: RSA-PSS parameters: %w", err)
		}
		var mgfHash pkix.AlgorithmIdentifier
		if !p.MGF.Algorithm.Equal(oidMGF1) {
			return profile, 0, fmt.Errorf("pki: RSA-PSS mask generation %v: %w", p.MGF.Algorithm, x509.ErrUnsupportedAlgorithm)
		}
		if err := unmarshal(p.MGF.Parameters.FullBytes, &mgfHash); err != nil {
			return profile, 0, fmt.Errorf("pki: RSA-PSS mask generation: %w", err)
		}
		if !noParameters(p.Hash) || !noParameters(mgfHash) || !mgfHash.Algorithm.Equal(p.Hash.Algorithm) {
			return profile, 0, errors.New("pki: RSA-PSS with different digests of the message and of MGF1")
		}
		// a salt of the digest length is what RFC 4055 recommends, OpenSSL can write the longest that fits
		if p.Trailer != 1 || p.Salt < 1 || p.Salt > 16384/8 {
			return profile, 0, fmt.Errorf("pki: RSA-PSS with a salt of %d bytes and trailer %d", p.Salt, p.Trailer)
		}
		hashAlg, saltLength = p.Hash.Algorithm, p.Salt
	case alg.Algorithm.Equal(oidRSAEncryption) && digest != nil:
		if !noParameters(alg) {
			return profile, 0, errors.New("pki: rsaEncryption with parameters")
		}
		hashAlg = digest.Algorithm
	default:
		for _, spec := range profileSpecs[ECDSASHA256:] {
			if spec.family != familyRSAPSS && spec.signature.Equal(alg.Algorithm) {
				hashAlg, want = spec.digest, spec.family
			}
		}
		if hashAlg == nil {
			return profile, 0, unsupported
		}
		if !noParameters(alg) {
			return profile, 0, fmt.Errorf("pki: signature algorithm %v with parameters", alg.Algorithm)
		}
	}
	if digest != nil && (!digest.Algorithm.Equal(hashAlg) || !noParameters(*digest)) {
		return profile, 0, fmt.Errorf("pki: digest algorithm %v with signature algorithm %v", digest.Algorithm, alg.Algorithm)
	}
	for _, spec := range profileSpecs[ECDSASHA256:] {
		if spec.family == want && spec.digest.Equal(hashAlg) {
			return spec, saltLength, nil
		}
	}
	return profile, 0, unsupported
}

// verifyClassic checks an ECDSA or RSA signature over digest. A key of
// another family than the profile is an error, not a reason to try another.
func verifyClassic(pub crypto.PublicKey, spec profileSpec, saltLength int, digest, signature []byte) error {
	if len(digest) != spec.hash.Size() { // ECDSA would cut a longer one
		return fmt.Errorf("pki: digest of %d bytes for %s: %w", len(digest), spec.name, ErrInvalidSignature)
	}
	valid := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if spec.family != familyECDSA {
			return fmt.Errorf("pki: %s with an ECDSA key", spec.name)
		}
		valid = ecdsa.VerifyASN1(k, digest, signature)
	case *rsa.PublicKey:
		switch spec.family {
		case familyRSA:
			valid = rsa.VerifyPKCS1v15(k, spec.hash, digest, signature) == nil
		case familyRSAPSS:
			valid = rsa.VerifyPSS(k, spec.hash, digest, signature, &rsa.PSSOptions{SaltLength: saltLength, Hash: spec.hash}) == nil
		default:
			return fmt.Errorf("pki: %s with an RSA key", spec.name)
		}
	default:
		return fmt.Errorf("pki: %s with a key of type %T", spec.name, pub)
	}
	if !valid {
		return ErrInvalidSignature
	}
	return nil
}

// checkDataSignature checks signature, the content of the signature
// BIT STRING of a certificate, CRL or OCSP message, over data by the key of
// signer under alg.
func checkDataSignature(signer *x509.Certificate, alg pkix.AlgorithmIdentifier, data, signature []byte) error {
	pub, err := parseSignatureKey(signer.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	if key, ok := pub.(*PublicKey); ok {
		return key.CheckSignature(alg.Algorithm, data, signature)
	}
	spec, saltLength, err := parseClassicSignature(alg, nil)
	if err != nil {
		return err
	}
	h, err := newDigest(spec.digest, dstu9311.DKE1())
	if err != nil {
		return err
	}
	h.Write(data)
	return verifyClassic(pub, spec, saltLength, h.Sum(nil), signature)
}

// A signingKey is a signer checked against the certificate or key it signs
// for.
type signingKey struct {
	signer  crypto.Signer
	pub     crypto.PublicKey // of parseSignatureKey
	profile SignatureProfile
	spec    profileSpec
}

// newSigningKey checks that signer holds the key of spki, a DER
// SubjectPublicKeyInfo, and that the key can sign with profile. owner names
// the holder of spki in errors.
func newSigningKey(signer crypto.Signer, profile SignatureProfile, spki []byte, owner string) (*signingKey, error) {
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	pub, err := parseSignatureKey(spki)
	if err != nil {
		return nil, err
	}
	fits := false
	switch k := pub.(type) {
	case *PublicKey:
		fits = spec.family == familyDSTU
	case *ecdsa.PublicKey:
		fits = spec.family == familyECDSA
	case *rsa.PublicKey:
		// PSS needs room for the digest, a salt of its length and two bytes
		fits = spec.family == familyRSA || spec.family == familyRSAPSS && (k.N.BitLen()+6)/8 >= 2*spec.hash.Size()+2
	}
	if !fits {
		return nil, fmt.Errorf("pki: %v does not fit the key of the %s: %w", profile, owner, x509.ErrUnsupportedAlgorithm)
	}
	if signer == nil {
		return nil, fmt.Errorf("pki: no private key for the %s", owner)
	}
	if !samePublicKey(pub, signer.Public()) {
		return nil, fmt.Errorf("pki: the private key does not belong to the %s", owner)
	}
	return &signingKey{signer, pub, profile, spec}, nil
}

// algorithm returns the signature algorithm identifier of k.
func (k *signingKey) algorithm() (pkix.AlgorithmIdentifier, error) {
	switch k.spec.family {
	case familyRSA:
		return pkix.AlgorithmIdentifier{Algorithm: k.spec.signature, Parameters: asn1.NullRawValue}, nil
	case familyRSAPSS:
		digest := pkix.AlgorithmIdentifier{Algorithm: k.spec.digest, Parameters: asn1.NullRawValue}
		mgf, err := asn1.Marshal(digest)
		if err != nil {
			return pkix.AlgorithmIdentifier{}, fmt.Errorf("pki: RSA-PSS mask generation: %w", err)
		}
		params, err := asn1.Marshal(pssParameters{
			Hash:    digest,
			MGF:     pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgf}},
			Salt:    k.spec.hash.Size(),
			Trailer: 1,
		})
		if err != nil {
			return pkix.AlgorithmIdentifier{}, fmt.Errorf("pki: RSA-PSS parameters: %w", err)
		}
		return pkix.AlgorithmIdentifier{Algorithm: k.spec.signature, Parameters: asn1.RawValue{FullBytes: params}}, nil
	case familyDSTU, familyECDSA:
	}
	alg := k.spec.signature
	if pub, ok := k.pub.(*PublicKey); ok && alg == nil {
		alg = dstuKeyOID(pub.Key.Curve(), true)
	}
	return pkix.AlgorithmIdentifier{Algorithm: alg}, nil
}

// digest returns the digest of data that k signs.
func (k *signingKey) digest(data []byte) ([]byte, error) {
	h, err := newDigest(k.spec.digest, keyDKE(k.pub))
	if err != nil {
		return nil, err
	}
	h.Write(data)
	return h.Sum(nil), nil
}

// sign returns the signature of digest as a SignerInfo carries it, checked
// with the public key: a provider that answers with something else must not
// end up in a document.
func (k *signingKey) sign(ctx context.Context, random io.Reader, digest []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("pki: signature: %w", err)
	}
	var opts crypto.SignerOpts = k.spec.hash
	switch k.spec.family {
	case familyDSTU:
		opts = DSTUSignerOpts{k.profile}
	case familyRSAPSS:
		opts = &rsa.PSSOptions{SaltLength: k.spec.hash.Size(), Hash: k.spec.hash}
	case familyECDSA, familyRSA:
	}
	var signature []byte
	var err error
	if s, ok := k.signer.(ContextSigner); ok {
		signature, err = s.SignContext(ctx, random, digest, opts)
	} else {
		signature, err = k.signer.Sign(random, digest, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("pki: signature: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("pki: signature: %w", err)
	}
	if pub, ok := k.pub.(*PublicKey); ok {
		if size := 2 * ((pub.Key.Curve().Order().BitLen() + 7) / 8); len(signature) != size {
			return nil, fmt.Errorf("pki: the key returned a signature of %d bytes, want %d: %w", len(signature), size, ErrInvalidSignature)
		}
		err = pub.verify(digest, signature, true)
	} else {
		err = verifyClassic(k.pub, k.spec, k.spec.hash.Size(), digest, signature)
	}
	if err != nil {
		return nil, fmt.Errorf("pki: the key returned a bad signature: %w", err)
	}
	return signature, nil
}

// algorithmDER returns the signature algorithm identifier of k in DER.
func (k *signingKey) algorithmDER() ([]byte, error) {
	id, err := k.algorithm()
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(id)
	if err != nil {
		return nil, fmt.Errorf("pki: signature algorithm: %w", err)
	}
	return der, nil
}

// signData signs data and returns the signature as certificates, CRLs,
// requests and OCSP messages carry it: r||s little-endian of DSTU 4145 in a
// DER OCTET STRING.
func (k *signingKey) signData(ctx context.Context, random io.Reader, data []byte) (asn1.BitString, error) {
	digest, err := k.digest(data)
	if err != nil {
		return asn1.BitString{}, err
	}
	sig, err := k.sign(ctx, random, digest)
	if err != nil {
		return asn1.BitString{}, err
	}
	if k.spec.family == familyDSTU {
		if sig, err = asn1.Marshal(sig); err != nil {
			return asn1.BitString{}, fmt.Errorf("pki: signature: %w", err)
		}
	}
	return asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}, nil
}
