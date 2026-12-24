package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/h0rn3t/uacrypto/dstu4145"
)

var (
	oidKeyBag       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidFriendlyName = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	// oidTrustedKeyUsage marks the bag of a trusted certificate entry of Java.
	oidTrustedKeyUsage = asn1.ObjectIdentifier{2, 16, 840, 1, 113894, 746875, 1, 1}
	oidAnyExtKeyUsage  = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
)

// ErrConversionLoss is returned by ConvertPKCS12ToJKS when the JKS cannot
// hold everything the PKCS#12 file does and the caller did not allow a loss.
var ErrConversionLoss = errors.New("pki: the conversion would lose data")

// A KeyStore is what a PKCS#12 file or a JKS key store holds, entry by entry:
// PFX without the association of its keys, names and certificates lost.
type KeyStore struct {
	Entries []KeyStoreEntry
}

// A KeyStoreEntry is a private key with its certificate chain, or a
// certificate alone when PKCS8 is nil.
type KeyStoreEntry struct {
	// Alias is the friendlyName of the key or certificate in PKCS#12 and the
	// alias in JKS; "" when a PKCS#12 file gives none.
	Alias string

	// PKCS8 is the private key in DER as the store holds it, with the
	// attributes such as the key agreement key of IIT
	// (ParsePKCS8KeyAgreementKey): DSTU 4145, RSA or ECDSA.
	PKCS8 []byte

	// Chain is, for a key, its certificate and then the issuer of each, as
	// far as the store has them; it may be empty in PKCS#12. For a certificate
	// entry it is that certificate, whose FriendlyName, LocalKeyID and
	// Attributes are those of the entry and stay empty.
	Chain []KeyStoreCertificate

	// Trusted says that a certificate entry is a trusted certificate of Java,
	// as every one in JKS is. A PKCS#12 file can also hold certificates that
	// belong to no key and are not marked as trusted.
	Trusted bool

	// LocalKeyID is the attribute that ties a key to its certificate in
	// PKCS#12, nil in JKS. EncodePKCS12 makes one for a key without it.
	LocalKeyID []byte

	// Attributes are the other attributes of the bag in PKCS#12.
	Attributes []CMSAttribute

	// Created is the creation time of the entry in JKS, zero when unknown.
	Created time.Time
}

// A KeyStoreCertificate is a certificate of a KeyStoreEntry with the
// attributes of its own bag in PKCS#12.
type KeyStoreCertificate struct {
	Certificate  *x509.Certificate
	FriendlyName string
	LocalKeyID   []byte // of the first certificate only when it differs from that of the key
	Attributes   []CMSAttribute
}

// NewKeyEntry returns the entry of key with its certificate chain, the
// certificate of the key first: a *dstu4145.PrivateKey, written as IIT writes
// it, an *rsa.PrivateKey or an *ecdsa.PrivateKey. For another form of a
// DSTU 4145 key set PKCS8 yourself, as with MarshalPKCS8PrivateKey.
func NewKeyEntry(alias string, key crypto.PrivateKey, chain ...*x509.Certificate) (KeyStoreEntry, error) {
	e := KeyStoreEntry{Alias: alias}
	var err error
	switch k := key.(type) {
	case *dstu4145.PrivateKey:
		e.PKCS8, err = marshalIITPrivateKey(k)
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
		if e.PKCS8, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
			err = fmt.Errorf("pki: PKCS#8: %w", err)
		}
	default:
		err = fmt.Errorf("pki: private key of type %T: %w", key, x509.ErrUnsupportedAlgorithm)
	}
	if err != nil {
		return KeyStoreEntry{}, err
	}
	for _, c := range chain {
		e.Chain = append(e.Chain, KeyStoreCertificate{Certificate: c})
	}
	return e, nil
}

// NewTrustedCertificateEntry returns the entry of a trusted certificate.
func NewTrustedCertificateEntry(alias string, cert *x509.Certificate) KeyStoreEntry {
	return KeyStoreEntry{Alias: alias, Trusted: true, Chain: []KeyStoreCertificate{{Certificate: cert}}}
}

// Signer returns the private key of e for the functions that sign: a
// *DSTUSigner, an *rsa.PrivateKey or an *ecdsa.PrivateKey.
func (e *KeyStoreEntry) Signer() (crypto.Signer, error) {
	if e.PKCS8 == nil {
		return nil, fmt.Errorf("pki: the entry %q has no private key", e.Alias)
	}
	return parsePKCS8Signer(e.PKCS8)
}

func parsePKCS8Signer(pkcs8 []byte) (crypto.Signer, error) {
	var alg struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey asn1.RawValue
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
		PublicKey  asn1.RawValue `asn1:"optional,tag:1"` // RFC 5958
	}
	if err := unmarshal(pkcs8, &alg); err != nil {
		return nil, fmt.Errorf("pki: PKCS#8: %w", err)
	}
	if _, _, ok := dstuKeyAlgorithm(alg.Algorithm.Algorithm); ok {
		key, err := ParsePKCS8PrivateKey(pkcs8)
		if err != nil {
			return nil, err
		}
		return NewDSTUSigner(key), nil
	}
	other, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("pki: PKCS#8: %w", err)
	}
	switch k := other.(type) {
	case *rsa.PrivateKey:
		return k, nil
	case *ecdsa.PrivateKey:
		return k, nil
	}
	return nil, fmt.Errorf("pki: private key of type %T: %w", other, x509.ErrUnsupportedAlgorithm)
}

// Destroy overwrites the private keys of s with zeros. Keys that Signer
// returned are other copies.
func (s *KeyStore) Destroy() {
	for i := range s.Entries {
		clear(s.Entries[i].PKCS8)
	}
}

// PKCS12Protection selects how EncodePKCS12 protects a file. The zero values
// of Hash and MACHash are the profile of IIT that EncodePFX writes.
type PKCS12Protection struct {
	// Hash selects the encryption of the keys: 0 is GOST 28147-89 in CFB under
	// PBKDF2 on HMAC GOST 34.311, and crypto.SHA224, SHA256, SHA384 or SHA512
	// is AES-256-CBC under PBKDF2 on HMAC with that hash.
	Hash crypto.Hash

	// MACHash is the hash of the MAC over the file: 0 for GOST 34.311, or one
	// of the same four.
	MACHash crypto.Hash

	// Iterations of PBKDF2 for each key and the encrypted certificates, and of
	// the MAC key, at least 1. All of them in one file take at most 2^24, the
	// bound of DecodePKCS12. IIT uses 10000.
	Iterations int

	// EncryptCertificates also encrypts the certificates, as Java and OpenSSL
	// do; IIT leaves them in the clear.
	EncryptCertificates bool
}

// DecodePKCS12 opens a PKCS#12 file in DER or BER with its entries: what
// DecodePFX reads, with keys of RSA and ECDSA too. It ties each key to its
// certificate by the public key, and by localKeyID when several certificates
// carry it, builds the chain from the certificates of the file by issuer and
// signature, and returns the certificates left over as entries of their own;
// the order of the bags does not matter to any of it. Keys come first, each in
// the order of the file.
//
// Unlike DecodePFX it takes no file without a MAC, whose entries nothing
// protects from change, and skips nothing: a bag it does not know, such as a
// CRL or a secret, wraps x509.ErrUnsupportedAlgorithm. A MAC that does not
// match, from a wrong password or a changed file, wraps ErrIncorrectPassword
// and releases no entry.
func DecodePKCS12(data []byte, password string) (*KeyStore, error) {
	raw, err := openPFX(data, password, true)
	if err != nil {
		return nil, err
	}
	bags := make([]storeBag, 0, len(raw))
	for i := range raw {
		b, err := raw[i].entry()
		if err != nil {
			for _, r := range raw {
				clear(r.pkcs8)
			}
			return nil, err
		}
		bags = append(bags, b)
	}
	return assembleKeyStore(bags)
}

// storeBag is a key bag or a certificate bag with its attributes.
type storeBag struct {
	pkcs8        []byte
	cert         *x509.Certificate // nil for a key
	friendlyName string
	localKeyID   []byte
	trusted      bool
	attributes   []CMSAttribute
}

// entry reads the attributes of b, which DecodePFX does not look at.
func (b *pfxBag) entry() (storeBag, error) {
	out := storeBag{pkcs8: b.pkcs8, cert: b.cert}
	if out.pkcs8 == nil && out.cert == nil {
		return out, fmt.Errorf("pki: PKCS#12 bag %v: %w", b.id, x509.ErrUnsupportedAlgorithm)
	}
	attrs, err := parseAttributes(b.attributes)
	if err != nil {
		return out, fmt.Errorf("pki: PKCS#12 bag attributes: %w", err)
	}
	for i, a := range attrs {
		if slices.ContainsFunc(attrs[:i], func(o attribute) bool { return o.Type.Equal(a.Type) }) {
			return out, fmt.Errorf("pki: PKCS#12 bag attribute %v twice", a.Type)
		}
		values, err := rawValues(a.Values.Bytes)
		if err != nil || len(values) == 0 {
			return out, fmt.Errorf("pki: PKCS#12 bag attribute %v without a value", a.Type)
		}
		switch {
		case a.Type.Equal(oidFriendlyName) && len(values) == 1:
			if out.friendlyName, err = parseBMPString(values[0]); err != nil {
				return out, fmt.Errorf("pki: friendlyName: %w", err)
			}
		case a.Type.Equal(oidLocalKeyID) && len(values) == 1:
			if err := unmarshal(values[0], &out.localKeyID); err != nil {
				return out, fmt.Errorf("pki: localKeyID: %w", err)
			}
		case a.Type.Equal(oidTrustedKeyUsage) && out.cert != nil:
			out.trusted = true
		default:
			out.attributes = append(out.attributes, CMSAttribute{Type: a.Type, Values: values})
		}
	}
	return out, nil
}

func parseBMPString(der []byte) (string, error) {
	var v asn1.RawValue
	if err := unmarshal(der, &v); err != nil {
		return "", err
	}
	if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagBMPString || len(v.Bytes)%2 != 0 {
		return "", errors.New("not a BMPString")
	}
	units := make([]uint16, len(v.Bytes)/2)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(v.Bytes[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// assembleKeyStore ties keys and certificates together, as DecodePKCS12
// describes.
func assembleKeyStore(bags []storeBag) (*KeyStore, error) {
	s := new(KeyStore)
	used := make([]bool, len(bags))
	publicKeys := make(map[*storeBag]crypto.PublicKey, len(bags)) // checking a point on a curve is slow, once is enough
	for i := range bags {
		if bags[i].cert == nil {
			continue
		}
		if pub, err := parseSignatureKey(bags[i].cert.RawSubjectPublicKeyInfo); err == nil {
			publicKeys[&bags[i]] = pub
		}
	}
	// best returns the certificate bag that match accepts with the least rank
	best := func(match func(*storeBag) bool, rank func(*storeBag) int) int {
		found, foundRank := -1, 0
		for i := range bags {
			if bags[i].cert == nil || !match(&bags[i]) {
				continue
			}
			if r := rank(&bags[i]); found < 0 || r < foundRank {
				found, foundRank = i, r
			}
		}
		return found
	}
	for _, b := range bags {
		if b.pkcs8 == nil {
			continue
		}
		signer, err := parsePKCS8Signer(b.pkcs8)
		if err != nil {
			return nil, err
		}
		e := KeyStoreEntry{Alias: b.friendlyName, PKCS8: b.pkcs8, LocalKeyID: b.localKeyID, Attributes: b.attributes}
		i := best(func(c *storeBag) bool {
			return samePublicKey(publicKeys[c], signer.Public())
		}, func(c *storeBag) int {
			switch {
			case b.localKeyID != nil && bytes.Equal(c.localKeyID, b.localKeyID):
				return 0
			case !c.trusted:
				return 1
			}
			return 2
		})
		for i >= 0 {
			c := &bags[i]
			used[i] = true
			kc := KeyStoreCertificate{Certificate: c.cert, FriendlyName: c.friendlyName, LocalKeyID: c.localKeyID, Attributes: c.attributes}
			if len(e.Chain) == 0 && bytes.Equal(c.localKeyID, b.localKeyID) {
				kc.LocalKeyID = nil
			}
			e.Chain = append(e.Chain, kc)
			if len(e.Chain) == maxPathLength || bytes.Equal(c.cert.RawIssuer, c.cert.RawSubject) && CheckCertificateSignature(c.cert, c.cert) == nil {
				break
			}
			i = best(func(p *storeBag) bool {
				return bytes.Equal(p.cert.RawSubject, c.cert.RawIssuer) && CheckCertificateSignature(c.cert, p.cert) == nil &&
					!slices.ContainsFunc(e.Chain, func(k KeyStoreCertificate) bool { return k.Certificate.Equal(p.cert) })
			}, func(p *storeBag) int {
				switch { // a named or trusted certificate is rather an entry of its own
				case p.trusted:
					return 2
				case p.friendlyName != "":
					return 1
				}
				return 0
			})
		}
		s.Entries = append(s.Entries, e)
	}
	for i, b := range bags {
		if b.cert != nil && (b.trusted || !used[i]) {
			s.Entries = append(s.Entries, KeyStoreEntry{Alias: b.friendlyName, Trusted: b.trusted, LocalKeyID: b.localKeyID,
				Attributes: b.attributes, Chain: []KeyStoreCertificate{{Certificate: b.cert}}})
		}
	}
	return s, nil
}

// check checks what every format needs of e: a certificate that is the one of
// the key, and each certificate of the chain issued by the next.
func (e *KeyStoreEntry) check() error {
	for _, c := range e.Chain {
		if c.Certificate == nil || c.Certificate.Raw == nil {
			return fmt.Errorf("pki: the entry %q has a certificate without its DER", e.Alias)
		}
	}
	if e.PKCS8 == nil {
		if len(e.Chain) != 1 {
			return fmt.Errorf("pki: the certificate entry %q has %d certificates, want 1", e.Alias, len(e.Chain))
		}
		if c := e.Chain[0]; c.FriendlyName != "" || c.LocalKeyID != nil || c.Attributes != nil {
			return fmt.Errorf("pki: the attributes of the certificate entry %q belong to the entry", e.Alias)
		}
		return nil
	}
	if e.Trusted {
		return fmt.Errorf("pki: the key entry %q is marked as a trusted certificate", e.Alias)
	}
	signer, err := e.Signer()
	if err != nil {
		return fmt.Errorf("pki: the entry %q: %w", e.Alias, err)
	}
	for i, c := range e.Chain {
		if i == 0 {
			pub, err := parseSignatureKey(c.Certificate.RawSubjectPublicKeyInfo)
			if err != nil {
				return fmt.Errorf("pki: the entry %q: %w", e.Alias, err)
			}
			if !samePublicKey(pub, signer.Public()) {
				return fmt.Errorf("pki: the first certificate of the entry %q is not of its key", e.Alias)
			}
			continue
		}
		child := e.Chain[i-1].Certificate
		if !bytes.Equal(child.RawIssuer, c.Certificate.RawSubject) {
			return fmt.Errorf("pki: certificate %d of the entry %q did not issue the one before it", i, e.Alias)
		}
		if err := CheckCertificateSignature(child, c.Certificate); err != nil {
			return fmt.Errorf("pki: certificate %d of the entry %q did not issue the one before it: %w", i, e.Alias, err)
		}
	}
	return nil
}

// bags returns the bags of s, the keys and then the certificates, a
// certificate that several chains share once.
func (s *KeyStore) bags() (keys, certs []storeBag, err error) {
	ids := map[string][]byte{} // localKeyID of a key entry to its certificate
	addCert := func(b storeBag) {
		if !slices.ContainsFunc(certs, func(o storeBag) bool {
			return o.trusted == b.trusted && o.cert.Equal(b.cert) && o.friendlyName == b.friendlyName && bytes.Equal(o.localKeyID, b.localKeyID) &&
				slices.EqualFunc(o.attributes, b.attributes, equalAttributes)
		}) {
			certs = append(certs, b)
		}
	}
	for i := range s.Entries {
		e := &s.Entries[i]
		if err := e.check(); err != nil {
			return nil, nil, err
		}
		if e.PKCS8 == nil {
			continue
		}
		var leaf []byte
		if len(e.Chain) != 0 {
			leaf = e.Chain[0].Certificate.Raw
		}
		id := e.LocalKeyID
		if id == nil {
			if id, err = defaultLocalKeyID(e.PKCS8); err != nil {
				return nil, nil, err
			}
			for n := byte(1); ids[string(id)] != nil && !bytes.Equal(ids[string(id)], leaf); n++ {
				id = append(slices.Clip(id), n)
			}
		} else if other, ok := ids[string(id)]; ok && !bytes.Equal(other, leaf) {
			return nil, nil, fmt.Errorf("pki: the entry %q has the localKeyID of another key", e.Alias)
		}
		if leaf == nil {
			leaf = []byte{}
		}
		ids[string(id)] = leaf
		keys = append(keys, storeBag{pkcs8: e.PKCS8, friendlyName: e.Alias, localKeyID: id, attributes: e.Attributes})
		for j, c := range e.Chain {
			b := storeBag{cert: c.Certificate, friendlyName: c.FriendlyName, localKeyID: c.LocalKeyID, attributes: c.Attributes}
			if j == 0 && b.localKeyID == nil {
				b.localKeyID = id
			}
			addCert(b)
		}
	}
	for _, e := range s.Entries {
		if e.PKCS8 == nil {
			certs = append(certs, storeBag{cert: e.Chain[0].Certificate, friendlyName: e.Alias, localKeyID: e.LocalKeyID, trusted: e.Trusted, attributes: e.Attributes})
		}
	}
	return keys, certs, nil
}

func equalAttributes(a, b CMSAttribute) bool {
	return a.Type.Equal(b.Type) && slices.EqualFunc(a.Values, b.Values, bytes.Equal)
}

// defaultLocalKeyID is the SKI that IIT gives a DSTU 4145 key, or 20 bytes of
// the SHA-256 hash of another public key.
func defaultLocalKeyID(pkcs8 []byte) ([]byte, error) {
	signer, err := parsePKCS8Signer(pkcs8)
	if err != nil {
		return nil, err
	}
	if pub, ok := signer.Public().(*dstu4145.PublicKey); ok {
		return iitLocalKeyID(pub)
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("pki: public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

// EncodePKCS12 writes s as a PKCS#12 file under password with protection p,
// for DecodePKCS12, and, by the profile, IIT, or OpenSSL and Java. Salts and
// IVs come from random, normally crypto/rand.Reader. The first certificate of
// a key must be the one of its key, and each of the chain issued by the next.
//
// PKCS#12 stores no chains, only certificates: a store whose chains a reader
// could not build back the same way, as when two CA certificates fit one link,
// is an error rather than another store. Created is not written; a JKS store
// keeps it through ConvertJKSToPKCS12.
func EncodePKCS12(random io.Reader, s *KeyStore, password string, p PKCS12Protection) ([]byte, error) {
	keys, certs, err := s.bags()
	if err != nil {
		return nil, err
	}
	encryptions := len(keys)
	if p.EncryptCertificates && len(certs) != 0 {
		encryptions++
	}
	if err := p.check(encryptions); err != nil {
		return nil, err
	}
	back, err := assembleKeyStore(slices.Concat(keys, certs))
	if err != nil {
		return nil, err
	}
	if err := sameKeyStore(s, back); err != nil {
		return nil, err
	}

	var keyBags, certBags []safeBag
	for _, k := range keys {
		encrypted, err := encryptPKCS8(random, k.pkcs8, password, p.Hash, p.Iterations)
		if err != nil {
			return nil, err
		}
		attrs, err := k.safeAttributes()
		if err != nil {
			return nil, err
		}
		keyBags = append(keyBags, safeBag{oidShroudedKeyBag, explicit0(encrypted), attrs})
	}
	for _, c := range certs {
		value, err := marshalCertBag(c.cert)
		if err != nil {
			return nil, err
		}
		attrs, err := c.safeAttributes()
		if err != nil {
			return nil, err
		}
		certBags = append(certBags, safeBag{oidCertBag, explicit0(value), attrs})
	}
	if !p.EncryptCertificates {
		return sealPFX(random, [][]safeBag{append(keyBags, certBags...)}, nil, password, p)
	}
	return sealPFX(random, [][]safeBag{keyBags}, certBags, password, p)
}

// sameKeyStore reports a difference between the entries of want and those
// read back in got, whose certificate entries come last.
func sameKeyStore(want, got *KeyStore) error {
	ordered := slices.Clone(want.Entries)
	slices.SortStableFunc(ordered, func(a, b KeyStoreEntry) int {
		order := func(e KeyStoreEntry) int {
			if e.PKCS8 != nil {
				return 0
			}
			return 1
		}
		return order(a) - order(b)
	})
	if len(ordered) != len(got.Entries) {
		return fmt.Errorf("pki: PKCS#12 would hold %d entries of %d: a certificate would join the chain of a key", len(got.Entries), len(ordered))
	}
	for i, w := range ordered {
		g := got.Entries[i]
		if w.Alias != g.Alias || w.Trusted != g.Trusted || !bytes.Equal(w.PKCS8, g.PKCS8) ||
			!slices.EqualFunc(w.Chain, g.Chain, func(a, b KeyStoreCertificate) bool {
				return a.Certificate.Equal(b.Certificate) && a.FriendlyName == b.FriendlyName && slices.EqualFunc(a.Attributes, b.Attributes, equalAttributes)
			}) {
			return fmt.Errorf("pki: PKCS#12 cannot tell which certificates belong to the entry %q", w.Alias)
		}
	}
	return nil
}

func (b *storeBag) safeAttributes() ([]attribute, error) {
	var attrs []attribute
	if b.friendlyName != "" {
		name := asn1.RawValue{Tag: asn1.TagBMPString}
		for _, c := range utf16.Encode([]rune(b.friendlyName)) {
			name.Bytes = binary.BigEndian.AppendUint16(name.Bytes, c)
		}
		v, err := asn1.Marshal(name)
		if err != nil {
			return nil, fmt.Errorf("pki: friendlyName: %w", err)
		}
		attrs = append(attrs, newAttribute(oidFriendlyName, v))
	}
	if b.localKeyID != nil {
		v, err := asn1.Marshal(b.localKeyID)
		if err != nil {
			return nil, fmt.Errorf("pki: localKeyID: %w", err)
		}
		attrs = append(attrs, newAttribute(oidLocalKeyID, v))
	}
	if b.trusted {
		v, err := asn1.Marshal(oidAnyExtKeyUsage)
		if err != nil {
			return nil, fmt.Errorf("pki: trusted key usage: %w", err)
		}
		attrs = append(attrs, newAttribute(oidTrustedKeyUsage, v))
	}
	for i, a := range b.attributes {
		if a.Type.Equal(oidFriendlyName) || a.Type.Equal(oidLocalKeyID) || a.Type.Equal(oidTrustedKeyUsage) && b.cert != nil ||
			slices.ContainsFunc(b.attributes[:i], func(o CMSAttribute) bool { return o.Type.Equal(a.Type) }) {
			return nil, fmt.Errorf("pki: PKCS#12 bag attribute %v has a field of its own or is given twice", a.Type)
		}
		if len(a.Values) == 0 {
			return nil, fmt.Errorf("pki: PKCS#12 bag attribute %v without a value", a.Type)
		}
		for _, v := range a.Values {
			if err := checkDER(v); err != nil {
				return nil, fmt.Errorf("pki: PKCS#12 bag attribute %v: %w", a.Type, err)
			}
		}
		attrs = append(attrs, newAttribute(a.Type, slices.Concat(a.Values...)))
	}
	return attrs, nil
}

// ChangePKCS12Password returns the PKCS#12 file data under newPassword and
// protection p, with new salts and IVs. It first opens data with oldPassword
// and reads every entry, as DecodePKCS12 does and with its errors, so nothing
// is written from a file that is changed, or holds what the package would
// drop. data itself stays as it is; keep it until the new file is stored.
func ChangePKCS12Password(random io.Reader, data []byte, oldPassword, newPassword string, p PKCS12Protection) ([]byte, error) {
	if oldPassword == newPassword {
		return nil, errors.New("pki: the new password is the old one")
	}
	s, err := DecodePKCS12(data, oldPassword)
	if err != nil {
		return nil, err
	}
	defer s.Destroy()
	return EncodePKCS12(random, s, newPassword, p)
}

// JKSPasswords are the passwords of a JKS key store.
type JKSPasswords struct {
	Store string

	// Key returns the password of the key under alias; nil gives every key the
	// password of the store, as keytool does by default.
	Key func(alias string) string
}

func (p JKSPasswords) key(alias string) string {
	if p.Key == nil {
		return p.Store
	}
	return p.Key(alias)
}

// ConvertJKSToPKCS12 converts a JKS key store into a PKCS#12 file under
// password with protection p. Nothing is lost: the alias becomes friendlyName,
// a trusted certificate keeps the mark of Java, and the creation time goes
// into localKeyID as "Time <ms>", where Java keeps it.
func ConvertJKSToPKCS12(random io.Reader, data []byte, passwords JKSPasswords, password string, p PKCS12Protection) ([]byte, error) {
	s, err := DecodeJKSKeyStore(data, passwords)
	if err != nil {
		return nil, err
	}
	defer s.Destroy()
	ids := map[string]bool{}
	for i := range s.Entries {
		e := &s.Entries[i]
		base := "Time " + strconv.FormatInt(e.Created.UnixMilli(), 10)
		id := base
		for n := 2; ids[id]; n++ { // two entries of one millisecond
			id = base + " " + strconv.Itoa(n)
		}
		ids[id] = true
		e.LocalKeyID = []byte(id)
	}
	return EncodePKCS12(random, s, password, p)
}

// parseJavaTime reads the creation time that Java and ConvertJKSToPKCS12 keep
// in localKeyID.
func parseJavaTime(id []byte) (time.Time, bool) {
	s, ok := strings.CutPrefix(string(id), "Time ")
	if !ok {
		return time.Time{}, false
	}
	s, _, _ = strings.Cut(s, " ")
	ms, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(ms), true
}

// A ConversionLoss is a field of a PKCS#12 entry that JKS cannot hold.
type ConversionLoss struct {
	Alias string // of the entry in the PKCS#12 file
	Field string // what is lost; never its value
}

// ConvertPKCS12ToJKS converts a PKCS#12 file into a JKS key store.
//
// JKS holds aliases in lower case, keys with a chain, trusted certificates
// and creation times, and nothing else. When the file has more, the losses
// are returned: a localKeyID other than the "Time <ms>" of Java, other bag
// attributes, names of the certificates in a chain, the case of an alias, a
// missing alias, for which a number is taken, and a certificate that is not
// marked as trusted, which is left out, as JKS would make it trusted. With
// allowLoss the store is written without them; otherwise there is no store
// and the error is ErrConversionLoss.
//
// Aliases that JKS cannot tell apart and a key without a certificate are an
// error in both modes.
func ConvertPKCS12ToJKS(random io.Reader, data []byte, password string, passwords JKSPasswords, allowLoss bool) ([]byte, []ConversionLoss, error) {
	s, err := DecodePKCS12(data, password)
	if err != nil {
		return nil, nil, err
	}
	defer s.Destroy()
	var losses []ConversionLoss
	out := new(KeyStore)
	taken := map[string]bool{}
	for _, e := range s.Entries {
		taken[strings.ToLower(e.Alias)] = true
	}
	for _, e := range s.Entries {
		lose := func(field string) { losses = append(losses, ConversionLoss{e.Alias, field}) }
		if e.PKCS8 == nil && !e.Trusted {
			lose("certificate not marked as trusted")
			continue
		}
		j := KeyStoreEntry{Alias: strings.ToLower(e.Alias), PKCS8: e.PKCS8, Trusted: e.Trusted}
		if j.Alias != e.Alias {
			lose("case of the alias")
		}
		if e.Alias == "" {
			lose("missing friendlyName")
			for n := 1; taken[j.Alias]; n++ {
				j.Alias = strconv.Itoa(n)
			}
			taken[j.Alias] = true
		}
		if created, ok := parseJavaTime(e.LocalKeyID); ok {
			j.Created = created
		} else if e.LocalKeyID != nil {
			lose("localKeyID")
		}
		for _, a := range e.Attributes {
			lose("attribute " + a.Type.String())
		}
		for i, c := range e.Chain {
			prefix := "certificate " + strconv.Itoa(i) + ": "
			if c.FriendlyName != "" && (i > 0 || c.FriendlyName != e.Alias) {
				lose(prefix + "friendlyName")
			}
			if c.LocalKeyID != nil {
				lose(prefix + "localKeyID")
			}
			for _, a := range c.Attributes {
				lose(prefix + "attribute " + a.Type.String())
			}
			j.Chain = append(j.Chain, KeyStoreCertificate{Certificate: c.Certificate})
		}
		out.Entries = append(out.Entries, j)
	}
	jks, err := EncodeJKS(random, out, passwords)
	if err != nil {
		return nil, losses, err
	}
	if len(losses) != 0 && !allowLoss {
		clear(jks)
		return nil, losses, ErrConversionLoss
	}
	return jks, losses, nil
}
