package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/h0rn3t/uacrypto/dstu9311"
)

// defaultMaxEmbeddedContent bounds the content CreateSignedData keeps in
// memory for an attached signature.
const defaultMaxEmbeddedContent = 64 << 20

// A CMSSigner is one signer of a SignedData.
type CMSSigner struct {
	Certificate *x509.Certificate

	// Key signs for Certificate: NewDSTUSigner of a DSTU 4145 key, an
	// *ecdsa.PrivateKey, an *rsa.PrivateKey, or the key of a provider, such as
	// a ProviderSigner. It gets the digest of the DER signed attributes and
	// returns the signature in the form of DSTUSigner.Sign, or that of
	// crypto/ecdsa and crypto/rsa.
	Key crypto.Signer

	// Profile must fit the key; it has no default.
	Profile SignatureProfile

	// SignedAttributes and UnsignedAttributes are added to those the package
	// writes itself: contentType, messageDigest, signingTime and
	// signingCertificateV2, and the time-stamps and validation data of
	// AddSignatureTimeStamp and AddValidationData. An attribute of those
	// types, an OID given twice, and a value that is not DER are errors.
	SignedAttributes   []CMSAttribute
	UnsignedAttributes []CMSAttribute
}

// A CMSAttribute is an attribute of a signer (RFC 5652, 5.3): its type and
// one or more values, each a DER value.
type CMSAttribute struct {
	Type   asn1.ObjectIdentifier
	Values [][]byte
}

// SignedDataOptions select what CreateSignedData, CreateSignedDataDigest and
// AddSigners write besides the signers.
type SignedDataOptions struct {
	// Detached leaves the content out of the SignedData, as in a .p7s next to
	// the file. CreateSignedDataDigest always does so; AddSigners keeps what
	// the SignedData has.
	Detached bool

	// MaxEmbeddedContent is the most bytes of content that CreateSignedData
	// keeps in memory when it is not detached; more is an error. Zero means
	// 64 MiB.
	MaxEmbeddedContent int64

	// Certificates and RevocationLists are written besides the certificates
	// of the signers, for a verifier to build the path from. Being in a
	// SignedData makes nothing trusted: VerifyCertificate takes the roots
	// from its caller.
	Certificates    []*x509.Certificate
	RevocationLists []*x509.RevocationList
}

// managedAttributes are the attribute types that the package writes itself,
// or that change what other attributes mean, and does not take from a caller.
var managedAttributes = []asn1.ObjectIdentifier{
	oidContentType, oidMessageDigest, oidSigningTime, oidSigningCert, oidSigningCertV2,
	oidSignatureTimeStamp, oidCertificateRefs, oidRevocationRefs, oidCertValues, oidRevocationValues,
	{1, 2, 840, 113549, 1, 9, 6},         // countersignature
	{1, 2, 840, 113549, 1, 9, 16, 2, 25}, // CAdES-C-timestamp
	{1, 2, 840, 113549, 1, 9, 16, 2, 26}, // time-stamped certificates and CRL references
	{1, 2, 840, 113549, 1, 9, 16, 2, 27}, // archive-time-stamp
	{1, 2, 840, 113549, 1, 9, 16, 2, 48}, // archive-time-stamp v2
	{0, 4, 0, 1733, 2, 2},                // long-term-validation
	{0, 4, 0, 1733, 2, 4},                // archive-time-stamp v3
	{0, 4, 0, 1733, 2, 5},                // ats-hash-index
	{0, 4, 0, 19122, 1, 5},               // ats-hash-index v3
}

// archiveAttributes are the attributes whose hash covers the certificates or
// CRLs of the whole SignedData, so that adding to it could break them.
var archiveAttributes = managedAttributes[len(managedAttributes)-6:]

// cmsKey is a CMSSigner after its checks.
type cmsKey struct {
	*signingKey
	cert             *x509.Certificate
	signed, unsigned []attribute
}

func newCMSKey(s CMSSigner) (*cmsKey, error) {
	if s.Certificate == nil {
		return nil, errors.New("pki: CMS signer without a certificate")
	}
	key, err := newSigningKey(s.Key, s.Profile, s.Certificate.RawSubjectPublicKeyInfo, "certificate")
	if err != nil {
		return nil, err
	}
	k := &cmsKey{signingKey: key, cert: s.Certificate}
	if k.signed, err = customAttributes(s.SignedAttributes); err != nil {
		return nil, fmt.Errorf("pki: signed attributes: %w", err)
	}
	if k.unsigned, err = customAttributes(s.UnsignedAttributes); err != nil {
		return nil, fmt.Errorf("pki: unsigned attributes: %w", err)
	}
	return k, nil
}

// newCMSKeys checks every signer before any of them signs.
func newCMSKeys(signers []CMSSigner) ([]*cmsKey, error) {
	if len(signers) == 0 {
		return nil, errors.New("pki: SignedData without signers")
	}
	keys := make([]*cmsKey, 0, len(signers))
	for i, s := range signers {
		k, err := newCMSKey(s)
		if err != nil {
			return nil, fmt.Errorf("signer %d: %w", i, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// customAttributes checks the attributes of a caller and converts them.
func customAttributes(attrs []CMSAttribute) ([]attribute, error) {
	out := make([]attribute, 0, len(attrs))
	for i, a := range attrs {
		if slices.ContainsFunc(managedAttributes, a.Type.Equal) {
			return nil, fmt.Errorf("%v is written by the package", a.Type)
		}
		if slices.ContainsFunc(attrs[:i], func(b CMSAttribute) bool { return b.Type.Equal(a.Type) }) {
			return nil, fmt.Errorf("%v is given twice", a.Type)
		}
		if len(a.Values) == 0 {
			return nil, fmt.Errorf("%v has no value", a.Type)
		}
		values := slices.Clone(a.Values)
		slices.SortFunc(values, bytes.Compare) // the order of SET OF in DER
		for _, v := range values {
			if err := checkDER(v); err != nil {
				return nil, fmt.Errorf("%v: %w", a.Type, err)
			}
		}
		out = append(out, newAttribute(a.Type, slices.Concat(values...)))
	}
	return out, nil
}

func newAttribute(oid asn1.ObjectIdentifier, values []byte) attribute {
	return attribute{Type: oid, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: values}}
}

// signerInfo signs contentDigest, the digest of content of type contentType,
// and returns the SignerInfo. A zero signingTime leaves the attribute out.
func (k *cmsKey) signerInfo(ctx context.Context, random io.Reader, contentType asn1.ObjectIdentifier, contentDigest []byte, signingTime time.Time) (signerInfo, error) {
	digestAlg := pkix.AlgorithmIdentifier{Algorithm: k.spec.digest}
	// Ukrainian tools hash the certificate with ДКЕ №1 whatever the key's DKE
	certHash, err := newDigest(k.spec.digest, dstu9311.DKE1())
	if err != nil {
		return signerInfo{}, err
	}
	certHash.Write(k.cert.Raw)
	type essCertIDv2 struct {
		Hash         pkix.AlgorithmIdentifier `asn1:"optional"`
		CertHash     []byte
		IssuerSerial issuerSerial
	}
	certID := essCertIDv2{Hash: digestAlg, CertHash: certHash.Sum(nil), IssuerSerial: newIssuerSerial(k.cert)}
	if k.spec.digest.Equal(oidSHA256) {
		certID.Hash = pkix.AlgorithmIdentifier{} // the DEFAULT, which DER leaves out (RFC 5035, 4)
	}

	var attrs []attribute
	for _, a := range []struct {
		oid   asn1.ObjectIdentifier
		value any
	}{
		{oidContentType, contentType},
		{oidSigningTime, signingTime.UTC().Truncate(time.Second)},
		{oidMessageDigest, contentDigest},
		{oidSigningCertV2, struct{ Certs []essCertIDv2 }{[]essCertIDv2{certID}}},
	} {
		if a.oid.Equal(oidSigningTime) && signingTime.IsZero() {
			continue
		}
		v, err := asn1.Marshal(a.value)
		if err != nil {
			return signerInfo{}, fmt.Errorf("pki: signed attribute %v: %w", a.oid, err)
		}
		attrs = append(attrs, newAttribute(a.oid, v))
	}
	signedAttrs, err := asn1.MarshalWithParams(append(attrs, k.signed...), "set")
	if err != nil {
		return signerInfo{}, fmt.Errorf("pki: signed attributes: %w", err)
	}

	digest, err := k.digest(signedAttrs)
	if err != nil {
		return signerInfo{}, err
	}
	signatureAlg, err := k.algorithm()
	if err != nil {
		return signerInfo{}, err
	}
	signature, err := k.sign(ctx, random, digest)
	if err != nil {
		return signerInfo{}, err
	}
	sid, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: k.cert.RawIssuer}, k.cert.SerialNumber})
	if err != nil {
		return signerInfo{}, fmt.Errorf("pki: certificate identifier: %w", err)
	}
	si := signerInfo{
		Version:            1,
		SID:                asn1.RawValue{FullBytes: sid},
		DigestAlgorithm:    digestAlg,
		SignedAttrs:        asn1.RawValue{FullBytes: append([]byte{0xa0}, signedAttrs[1:]...)}, // [0] IMPLICIT SET
		SignatureAlgorithm: signatureAlg,
		Signature:          signature,
	}
	if len(k.unsigned) != 0 {
		if err := si.setUnsignedAttrs(k.unsigned); err != nil {
			return signerInfo{}, err
		}
	}
	return si, nil
}

// newSignedData returns the SignedData of the signers over content, nil for a
// detached one, with certs and crls.
func newSignedData(contentType asn1.ObjectIdentifier, content []byte, signers []signerInfo, certs []*x509.Certificate, crls []*x509.RevocationList) (*signedData, error) {
	encap := struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"optional,explicit,tag:0"` // left out when nil, not when empty
	}{contentType, content}
	rawEncap, err := asn1.Marshal(encap)
	if err != nil {
		return nil, fmt.Errorf("pki: EncapsulatedContentInfo: %w", err)
	}
	sd := &signedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: []byte{0x31, 0x00}},
		Encap:            asn1.RawValue{FullBytes: rawEncap},
		SignerInfos:      signers,
	}
	if !contentType.Equal(oidData) {
		sd.Version = 3 // RFC 5652, 5.1
	}
	if err := sd.addDigestAlgorithms(signers); err != nil {
		return nil, err
	}
	return sd, sd.addEvidence(certs, crls)
}

// addDigestAlgorithms adds the digest algorithms of signers that sd does not
// list yet.
func (sd *signedData) addDigestAlgorithms(signers []signerInfo) error {
	var algs []pkix.AlgorithmIdentifier
	rest, err := asn1.UnmarshalWithParams(sd.DigestAlgorithms.FullBytes, &algs, "set")
	if err != nil || len(rest) != 0 {
		return fmt.Errorf("%w: digest algorithms", ErrMalformed)
	}
	for _, si := range signers {
		if !slices.ContainsFunc(algs, func(a pkix.AlgorithmIdentifier) bool { return a.Algorithm.Equal(si.DigestAlgorithm.Algorithm) }) {
			algs = append(algs, si.DigestAlgorithm)
		}
	}
	raw, err := asn1.MarshalWithParams(algs, "set")
	if err != nil {
		return fmt.Errorf("pki: digest algorithms: %w", err)
	}
	sd.DigestAlgorithms = asn1.RawValue{FullBytes: raw}
	return nil
}

// addEvidence adds the certificates and CRLs that sd does not hold yet and
// keeps the others byte for byte.
func (sd *signedData) addEvidence(certs []*x509.Certificate, crls []*x509.RevocationList) error {
	rawCerts, rawCRLs := make([][]byte, 0, len(certs)), make([][]byte, 0, len(crls))
	for _, c := range certs {
		if c == nil || c.Raw == nil {
			return errors.New("pki: a certificate for SignedData without its DER")
		}
		rawCerts = append(rawCerts, c.Raw)
	}
	for _, l := range crls {
		if l == nil || l.Raw == nil {
			return errors.New("pki: a CRL for SignedData without its DER")
		}
		rawCRLs = append(rawCRLs, l.Raw)
	}
	for _, f := range []struct {
		field *asn1.RawValue
		tag   int
		add   [][]byte
	}{{&sd.Certificates, 0, rawCerts}, {&sd.CRLs, 1, rawCRLs}} {
		if len(f.add) == 0 {
			continue
		}
		values, err := rawValues(f.field.Bytes)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		for _, v := range f.add {
			if !slices.ContainsFunc(values, func(have []byte) bool { return bytes.Equal(have, v) }) {
				values = append(values, v)
			}
		}
		slices.SortFunc(values, bytes.Compare) // the order of SET OF in DER
		*f.field = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: f.tag, IsCompound: true, Bytes: slices.Concat(values...)}
	}
	return nil
}

// rawValues splits the content of a SET or SEQUENCE into its DER values.
func rawValues(content []byte) ([][]byte, error) {
	var values [][]byte
	for len(content) > 0 {
		var v asn1.RawValue
		var err error
		if content, err = asn1.Unmarshal(content, &v); err != nil {
			return nil, err
		}
		values = append(values, v.FullBytes)
	}
	return values, nil
}

// digestID tells apart the content digests that signers need: a DKE changes
// GOST 34.311 only.
type digestID struct {
	alg string
	dke dstu9311.Sbox
}

func (k *cmsKey) digestID() digestID {
	id := digestID{alg: k.spec.digest.String()}
	if k.spec.digest.Equal(oidGOST34311) {
		id.dke = keyDKE(k.pub)
	}
	return id
}

// CreateSignedData signs the content that content returns until io.EOF and
// returns a DER CMS SignedData of type data with every signer of signers, in
// the CAdES-BES form of SignData: a SignerInfo for each with the signed
// attributes contentType, signingTime (now), messageDigest and
// signingCertificateV2, and those of its CMSSigner. SignData is the same for
// one DSTU 4145 key in memory.
//
// The content is read once. A detached signature needs memory for the digests
// only, whatever its size; an attached one holds the content, up to
// opts.MaxEmbeddedContent. All signers are checked before the content is
// read, and an error of the reader, of ctx or of one signer leaves no result.
// Every signature is verified before it is returned. random, normally
// crypto/rand.Reader, goes to the signers.
func CreateSignedData(ctx context.Context, random io.Reader, content io.Reader, signers []CMSSigner, opts SignedDataOptions) ([]byte, error) {
	keys, err := newCMSKeys(signers)
	if err != nil {
		return nil, err
	}
	if content == nil {
		return nil, errors.New("pki: CreateSignedData without content")
	}
	hashes := map[digestID]hash.Hash{}
	var writers []io.Writer
	for _, k := range keys {
		if hashes[k.digestID()] != nil {
			continue
		}
		h, err := newDigest(k.spec.digest, keyDKE(k.pub))
		if err != nil {
			return nil, err
		}
		hashes[k.digestID()] = h
		writers = append(writers, h)
	}
	limit := opts.MaxEmbeddedContent
	if limit == 0 {
		limit = defaultMaxEmbeddedContent
	}
	source := io.Reader(contextReader{ctx.Err, content})
	embedded := bytes.NewBuffer([]byte{})
	if !opts.Detached {
		if limit < 0 {
			return nil, fmt.Errorf("pki: negative limit %d of the embedded content", limit)
		}
		writers = append(writers, embedded)
		if limit < 1<<63-1 {
			source = io.LimitReader(source, limit+1)
		}
	}
	n, err := io.Copy(io.MultiWriter(writers...), source)
	if err != nil {
		return nil, fmt.Errorf("pki: content: %w", err)
	}
	if !opts.Detached && n > limit {
		return nil, fmt.Errorf("pki: the content is longer than %d bytes, sign it detached or raise MaxEmbeddedContent", limit)
	}
	digests := make(map[digestID][]byte, len(hashes))
	for id, h := range hashes {
		digests[id] = h.Sum(nil)
	}
	kept := embedded.Bytes()
	if opts.Detached {
		kept = nil
	}
	return signDigests(ctx, random, kept, digests, keys, opts)
}

// contextReader ends reading when the context has ended; it holds its Err
// method alone.
type contextReader struct {
	err func() error
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// signDigests returns the marshalled SignedData of keys over digests.
func signDigests(ctx context.Context, random io.Reader, content []byte, digests map[digestID][]byte, keys []*cmsKey, opts SignedDataOptions) ([]byte, error) {
	infos, certs, err := signAll(ctx, random, oidData, digests, keys)
	if err != nil {
		return nil, err
	}
	sd, err := newSignedData(oidData, content, infos, append(certs, opts.Certificates...), opts.RevocationLists)
	if err != nil {
		return nil, err
	}
	return sd.marshal()
}

// signAll returns the SignerInfos of keys and their certificates.
func signAll(ctx context.Context, random io.Reader, contentType asn1.ObjectIdentifier, digests map[digestID][]byte, keys []*cmsKey) ([]signerInfo, []*x509.Certificate, error) {
	now := time.Now()
	infos := make([]signerInfo, 0, len(keys))
	certs := make([]*x509.Certificate, 0, len(keys))
	for i, k := range keys {
		si, err := k.signerInfo(ctx, random, contentType, digests[k.digestID()], now)
		if err != nil {
			return nil, nil, fmt.Errorf("signer %d (%s): %w", i, k.cert.Subject, err)
		}
		infos, certs = append(infos, si), append(certs, k.cert)
	}
	return infos, certs, nil
}

// A ContentDigest is a digest of content computed by the caller.
type ContentDigest struct {
	// Algorithm is the digest algorithm, SignatureProfile.DigestAlgorithm.
	Algorithm asn1.ObjectIdentifier

	// DKE is the DKE that GOST 34.311 hashed the content with, and must be
	// the one of the signer's key: PublicKey.DKE of its certificate. It is
	// required for GOST 34.311 and must be nil for other algorithms.
	DKE *dstu9311.Sbox

	Sum []byte
}

// CreateSignedDataDigest is CreateSignedData, always detached, of content
// that the caller has hashed: digests must hold the digest that the profile of
// every signer needs, one for each algorithm and, for GOST 34.311, DKE. A
// missing digest, one given twice, or one of the wrong length is an error
// before any key signs. The package cannot tell a digest of other content:
// the signature then does not verify over the content.
func CreateSignedDataDigest(ctx context.Context, random io.Reader, digests []ContentDigest, signers []CMSSigner, opts SignedDataOptions) ([]byte, error) {
	keys, err := newCMSKeys(signers)
	if err != nil {
		return nil, err
	}
	sums := make(map[digestID][]byte, len(digests))
	for _, d := range digests {
		id := digestID{alg: d.Algorithm.String()}
		gost := d.Algorithm.Equal(oidGOST34311)
		if gost != (d.DKE != nil) {
			return nil, fmt.Errorf("pki: content digest %v: a DKE goes with GOST 34.311, and only with it", d.Algorithm)
		}
		if gost {
			id.dke = *d.DKE
		}
		h, err := newDigest(d.Algorithm, id.dke)
		if err != nil {
			return nil, err
		}
		if len(d.Sum) != h.Size() {
			return nil, fmt.Errorf("pki: content digest %v of %d bytes, want %d", d.Algorithm, len(d.Sum), h.Size())
		}
		if sums[id] != nil {
			return nil, fmt.Errorf("pki: content digest %v is given twice", d.Algorithm)
		}
		sums[id] = d.Sum
	}
	for i, k := range keys {
		if sums[k.digestID()] == nil {
			return nil, fmt.Errorf("pki: signer %d: no content digest %v with the DKE of the key", i, k.spec.digest)
		}
	}
	return signDigests(ctx, random, nil, sums, keys, opts)
}

// AddSigners adds the parallel signatures of signers to signed, a SignedData
// in DER or BER, and returns it in DER. First it verifies every signature
// signed has, as VerifySignedData(signed, detached, certs) does: detached is
// the content when signed carries none, nil otherwise. The signatures there,
// with their attributes, time-stamps and validation data, are kept byte for
// byte; new certificates, those of the signers and of opts, new CRLs and
// digest algorithms join the ones of signed. In DER the signers go in the
// order of their encodings, so a new one need not come last. opts.Detached
// and opts.MaxEmbeddedContent are not used.
//
// Adding a signer to evidence that covers the whole SignedData could break
// it, so a signature with an archive time-stamp is an error, as is one with
// unsigned attributes in BER other than DER: time-stamps over them would not
// survive the new encoding. A time-stamp token is not extended either. signed
// is not changed.
func AddSigners(ctx context.Context, random io.Reader, signed, detached []byte, certs []*x509.Certificate, signers []CMSSigner, opts SignedDataOptions) ([]byte, error) {
	keys, err := newCMSKeys(signers)
	if err != nil {
		return nil, err
	}
	old, err := parseExtendable(signed, detached, certs)
	if err != nil {
		return nil, fmt.Errorf("pki: the signatures to add to: %w", err)
	}

	digests := make(map[digestID][]byte, len(keys))
	for _, k := range keys {
		if digests[k.digestID()] == nil {
			if digests[k.digestID()], err = k.digest(old.content); err != nil {
				return nil, err
			}
		}
	}
	infos, signerCerts, err := signAll(ctx, random, old.contentType, digests, keys)
	if err != nil {
		return nil, err
	}
	return old.add(infos, append(signerCerts, opts.Certificates...), opts.RevocationLists, detached, certs)
}

// An extendableSignedData is a verified SignedData that signers may join
// without a change of those it has.
type extendableSignedData struct {
	*signedData
	contentType asn1.ObjectIdentifier
	content     []byte
	signers     [][]byte // the DER of each SignerInfo
}

// parseExtendable verifies signed as VerifySignedData does and checks that
// more signers do not break its evidence, as AddSigners describes. The caller
// adds the context to an error.
func parseExtendable(signed, detached []byte, certs []*x509.Certificate) (*extendableSignedData, error) {
	if err := checkIITForms(signed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	contentType, content, _, err := verifySignedData(signed, detached, nil, certs)
	if err != nil {
		return nil, err
	}
	if contentType.Equal(oidTSTInfo) {
		return nil, errors.New("a time-stamp token has one signer")
	}
	der, err := toDER(signed)
	if err != nil {
		return nil, err
	}
	sd, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	e := &extendableSignedData{signedData: sd, contentType: contentType, content: content}
	for i, si := range sd.SignerInfos {
		attrs, err := parseAttributes(si.UnsignedAttrs)
		if err != nil {
			return nil, fmt.Errorf("signer %d unsigned attributes: %w", i, err)
		}
		for _, a := range attrs {
			if slices.ContainsFunc(archiveAttributes, a.Type.Equal) {
				return nil, fmt.Errorf("signer %d has an archive time-stamp (%v), which another signer could break", i, a.Type)
			}
		}
		if len(attrs) != 0 && !bytes.Equal(der, signed) {
			return nil, fmt.Errorf("signer %d has unsigned attributes in BER, whose time-stamps DER could break", i)
		}
		raw, err := asn1.Marshal(si)
		if err != nil {
			return nil, fmt.Errorf("signer %d: %w", i, err)
		}
		if !bytes.Contains(der, raw) {
			return nil, fmt.Errorf("signer %d is not in DER and would change", i)
		}
		e.signers = append(e.signers, raw)
	}
	return e, nil
}

// add returns e with the signers infos, whose certificates are among certs,
// and crls. It verifies the result with detached and pool, as parseExtendable
// did, and that the signers of e are still there byte for byte.
func (e *extendableSignedData) add(infos []signerInfo, certs []*x509.Certificate, crls []*x509.RevocationList, detached []byte, pool []*x509.Certificate) ([]byte, error) {
	e.SignerInfos = append(e.SignerInfos, infos...)
	if err := e.addDigestAlgorithms(infos); err != nil {
		return nil, err
	}
	if err := e.addEvidence(certs, crls); err != nil {
		return nil, err
	}
	out, err := e.marshal()
	if err != nil {
		return nil, err
	}
	for i, raw := range e.signers {
		if !bytes.Contains(out, raw) {
			return nil, fmt.Errorf("pki: signer %d would change", i)
		}
	}
	if _, _, _, err := verifySignedData(out, detached, nil, pool); err != nil {
		return nil, fmt.Errorf("pki: the signatures after adding: %w", err)
	}
	return out, nil
}

// ParseSignedDataRevocationLists returns the CRLs that a SignedData in DER or
// BER carries for the verifier. They are parsed and not verified: check each
// with ParseRevocationList(l.Raw, issuer). Other revocation formats are
// skipped. ParseCertificateBundle returns the certificates.
func ParseSignedDataRevocationLists(der []byte) ([]*x509.RevocationList, error) {
	sd, err := parseSignedData(der)
	if err != nil {
		return nil, err
	}
	values, err := rawValues(sd.CRLs.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: CRLs: %w", ErrMalformed, err)
	}
	var crls []*x509.RevocationList
	for _, v := range values {
		if v[0] != 0x30 {
			continue
		}
		l, err := x509.ParseRevocationList(v)
		if err != nil {
			return nil, fmt.Errorf("pki: CRL: %w", err)
		}
		crls = append(crls, l)
	}
	return crls, nil
}
