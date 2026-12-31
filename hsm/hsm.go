// Package hsm signs with keys inside an HSM or a token through PKCS#11, as a
// pki.KeyProvider, and opens envelopes with them, as a pki.KeyAgreer: the
// private key never leaves the device.
//
// It is a module of its own because it needs cgo and a PKCS#11 binding; the
// main module stays pure Go with the standard library alone.
//
// The caller loads the PKCS#11 library, opens a session and logs in, and
// closes them; a Provider only uses the session it is given and never sees the
// PIN:
//
//	provider, err := hsm.New(ctx, session, hsm.Options{})
//	signer, err := pki.NewProviderSigner(goctx, provider, hsm.KeyID(id))
//
// ECDSA (CKM_ECDSA), RSA PKCS #1 v1.5 (CKM_RSA_PKCS) and RSA-PSS
// (CKM_RSA_PKCS_PSS) are standard. PKCS#11 has no mechanism for DSTU 4145:
// each vendor numbers its own, so Options takes it. It is checked with SoftHSM,
// which has the standard mechanisms only; for a physical device follow
// README.md in this directory.
package hsm

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"github.com/miekg/pkcs11"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

// ErrKeyNotFound is returned when the token has no private key under the
// identifier, or more than one.
var ErrKeyNotFound = errors.New("hsm: not one private key with this CKA_ID")

// Options are what PKCS#11 leaves to the vendor.
type Options struct {
	// DSTU4145Mechanism is the mechanism of the device that signs a digest given
	// to it with DSTU 4145 and returns r||s, each little-endian of the byte
	// length of the curve order. Zero: the device has none, and a DSTU 4145 key
	// is not supported. In the numbering of UAPKI it is 0x80420031.
	DSTU4145Mechanism uint

	// DSTU4145KeyType is the CKA_KEY_TYPE of such keys, 0x80420131 in the
	// numbering of UAPKI. The token must hold the certificate of the key under
	// the same CKA_ID: vendors encode CKA_EC_POINT of DSTU 4145 differently, and
	// the certificate has the public key in the form of the standard.
	DSTU4145KeyType uint

	// DSTU4145DeriveMechanism is the mechanism of the device for
	// Diffie–Hellman with the cofactor on DSTU 4145 keys, which takes
	// CK_ECDH1_DERIVE_PARAMS; KeyAgreer needs it. Zero: the device has none. In
	// the numbering of UAPKI it is 0x80420044.
	DSTU4145DeriveMechanism uint
}

// A Provider signs with the keys of one PKCS#11 session. It is safe for
// concurrent use: a session does one operation at a time, so calls wait for
// each other. Open several sessions and Providers to sign in parallel.
type Provider struct {
	mu      sync.Mutex
	module  *pkcs11.Ctx
	session pkcs11.SessionHandle
	options Options
}

var _ pki.KeyProvider = (*Provider)(nil)

// New returns a Provider over session of module, which the caller has logged in
// and closes when done; after that every signature is an error.
func New(module *pkcs11.Ctx, session pkcs11.SessionHandle, options Options) *Provider {
	return &Provider{module: module, session: session, options: options}
}

// KeyID returns the key reference of pki.NewProviderSigner for the key with
// CKA_ID id: its hex digits.
func KeyID(id []byte) string { return hex.EncodeToString(id) }

// DescribeKey returns the public key of the token under the same CKA_ID as the
// private key and the profiles that the key (CKA_SIGN) and the mechanisms of
// the token allow.
func (p *Provider) DescribeKey(ctx context.Context, keyID string) (pki.ProviderKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return pki.ProviderKey{}, err
	}
	private, keyType, id, err := p.privateKey(keyID)
	if err != nil {
		return pki.ProviderKey{}, err
	}
	public, err := p.publicKey(id, keyType)
	if err != nil {
		return pki.ProviderKey{}, err
	}
	canSign, err := p.attribute(private, pkcs11.CKA_SIGN)
	if err != nil {
		return pki.ProviderKey{}, err
	}
	key := pki.ProviderKey{Public: public}
	if len(canSign) != 1 || canSign[0] == 0 {
		return key, nil
	}
	info, err := p.module.GetSessionInfo(p.session)
	if err != nil {
		return pki.ProviderKey{}, fmt.Errorf("hsm: session: %w", err)
	}
	for profile := pki.DSTU4145GOST34311; profile <= pki.RSAPSSSHA512; profile++ {
		mechanism, err := p.mechanism(profile, keyType)
		if err != nil {
			continue
		}
		m, err := p.module.GetMechanismInfo(info.SlotID, mechanism)
		if err == nil && m.Flags&pkcs11.CKF_SIGN != 0 {
			key.Profiles = append(key.Profiles, profile)
		}
	}
	return key, nil
}

// SignDigest signs digest with the key and the mechanism of profile. ctx is
// checked before the device is called: PKCS#11 cannot interrupt a call that is
// running, so it ends first, and its signature is dropped by pki.
func (p *Provider) SignDigest(ctx context.Context, keyID string, profile pki.SignatureProfile, digest []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, keyType, _, err := p.privateKey(keyID)
	if err != nil {
		return nil, err
	}
	mechanism, err := p.mechanism(profile, keyType)
	if err != nil {
		return nil, err
	}
	input := digest
	if mechanism[0].Mechanism == pkcs11.CKM_RSA_PKCS {
		if input, err = digestInfo(profile, digest); err != nil {
			return nil, err
		}
	}
	if err := p.module.SignInit(p.session, mechanism, key); err != nil {
		return nil, fmt.Errorf("hsm: %w", err)
	}
	signature, err := p.module.Sign(p.session, input)
	if err != nil {
		return nil, fmt.Errorf("hsm: %w", err)
	}
	if mechanism[0].Mechanism != pkcs11.CKM_ECDSA {
		return signature, nil
	}
	// PKCS#11 returns r||s big-endian, CMS and X.509 carry ECDSA-Sig-Value
	if len(signature) == 0 || len(signature)%2 != 0 {
		return nil, fmt.Errorf("hsm: ECDSA signature of %d bytes", len(signature))
	}
	half := len(signature) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:])})
}

// A KeyAgreer is a DSTU 4145 key agreement key of the device, for
// pki.OpenEnvelopedData.
type KeyAgreer struct {
	provider *Provider
	keyID    string
	public   *dstu4145.PublicKey
}

var _ pki.KeyAgreer = (*KeyAgreer)(nil)

// KeyAgreer returns the key agreement key keyID. As for a signature key, the
// token must hold its certificate under the same CKA_ID.
func (p *Provider) KeyAgreer(ctx context.Context, keyID string) (*KeyAgreer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, keyType, id, err := p.privateKey(keyID)
	if err != nil {
		return nil, err
	}
	if p.options.DSTU4145DeriveMechanism == 0 || keyType != p.options.DSTU4145KeyType {
		return nil, fmt.Errorf("hsm: key agreement with a key of type 0x%x: %w", keyType, errors.ErrUnsupported)
	}
	public, err := p.certificateKey(id)
	if err != nil {
		return nil, err
	}
	return &KeyAgreer{p, keyID, public.Key}, nil
}

// Public returns the public key from the certificate of the key.
func (k *KeyAgreer) Public() *dstu4145.PublicKey { return k.public }

// ECDH has the device agree with remote, with the cofactor, and returns the
// shared secret, which the device gives out as a session object: the x
// coordinate big-endian, as PKCS#11 defines it. The device must allow a
// derived key that is not sensitive; one that only unwraps keys inside is not
// supported. pki finds a secret in another form out by the MAC of the content
// key.
func (k *KeyAgreer) ECDH(remote *dstu4145.PublicKey) (secret []byte, err error) {
	if remote == nil || remote.Curve() != k.public.Curve() {
		return nil, errors.New("hsm: ECDH with a key on another curve")
	}
	point := remote.Bytes()
	slices.Reverse(point) // little-endian in an OCTET STRING, as in certificates
	encoded, err := asn1.Marshal(point)
	if err != nil {
		return nil, fmt.Errorf("hsm: public key: %w", err)
	}
	p := k.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	key, _, _, err := p.privateKey(k.keyID)
	if err != nil {
		return nil, err
	}
	params := pkcs11.NewECDH1DeriveParams(pkcs11.CKD_NULL, nil, encoded)
	object, err := p.module.DeriveKey(p.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(p.options.DSTU4145DeriveMechanism, params)}, key, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, (remote.Curve().Params().M+7)/8),
	})
	if err != nil {
		return nil, fmt.Errorf("hsm: key agreement: %w", err)
	}
	defer func() {
		if destroyed := p.module.DestroyObject(p.session, object); destroyed != nil {
			err = errors.Join(err, fmt.Errorf("hsm: the shared secret stays in the session: %w", destroyed))
		}
	}()
	return p.attribute(object, pkcs11.CKA_VALUE)
}

// ECDHStandard is errors.ErrUnsupported: only UAPKI envelopes without the
// cofactor need it.
func (k *KeyAgreer) ECDHStandard(*dstu4145.PublicKey) ([]byte, error) {
	return nil, fmt.Errorf("hsm: key agreement without the cofactor: %w", errors.ErrUnsupported)
}

// digests are the PKCS#11 numbers and the OIDs of SHA-2.
var digests = map[crypto.Hash]struct{ mechanism, mgf uint }{
	crypto.SHA256: {pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256},
	crypto.SHA384: {pkcs11.CKM_SHA384, pkcs11.CKG_MGF1_SHA384},
	crypto.SHA512: {pkcs11.CKM_SHA512, pkcs11.CKG_MGF1_SHA512},
}

// mechanism returns the mechanism of profile for a key of keyType.
func (p *Provider) mechanism(profile pki.SignatureProfile, keyType uint) ([]*pkcs11.Mechanism, error) {
	unsupported := fmt.Errorf("%w: %v with a key of type 0x%x", pki.ErrUnsupportedProfile, profile, keyType)
	var hash crypto.Hash
	switch profile {
	case pki.DSTU4145GOST34311, pki.DSTU4145Kupyna256, pki.DSTU4145Kupyna512:
		if p.options.DSTU4145Mechanism == 0 || keyType != p.options.DSTU4145KeyType {
			return nil, unsupported
		}
		return []*pkcs11.Mechanism{pkcs11.NewMechanism(p.options.DSTU4145Mechanism, nil)}, nil
	case pki.ECDSASHA256, pki.ECDSASHA384, pki.ECDSASHA512:
		if keyType != pkcs11.CKK_EC {
			return nil, unsupported
		}
		return []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, nil
	case pki.RSASHA256, pki.RSASHA384, pki.RSASHA512:
		if keyType != pkcs11.CKK_RSA {
			return nil, unsupported
		}
		return []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}, nil
	case pki.RSAPSSSHA256:
		hash = crypto.SHA256
	case pki.RSAPSSSHA384:
		hash = crypto.SHA384
	case pki.RSAPSSSHA512:
		hash = crypto.SHA512
	}
	if hash == 0 || keyType != pkcs11.CKK_RSA {
		return nil, unsupported
	}
	d := digests[hash]
	return []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_PSS, pkcs11.NewPSSParams(d.mechanism, d.mgf, uint(hash.Size())))}, nil
}

// digestInfo returns the DigestInfo that CKM_RSA_PKCS pads and signs.
func digestInfo(profile pki.SignatureProfile, digest []byte) ([]byte, error) {
	type algorithm struct {
		OID  asn1.ObjectIdentifier
		Null asn1.RawValue
	}
	der, err := asn1.Marshal(struct {
		Algorithm algorithm
		Digest    []byte
	}{algorithm{profile.DigestAlgorithm(), asn1.NullRawValue}, digest})
	if err != nil {
		return nil, fmt.Errorf("hsm: DigestInfo: %w", err)
	}
	return der, nil
}

// find returns the objects that match template.
func (p *Provider) find(template ...*pkcs11.Attribute) (objects []pkcs11.ObjectHandle, err error) {
	if err := p.module.FindObjectsInit(p.session, template); err != nil {
		return nil, fmt.Errorf("hsm: %w", err)
	}
	defer func() {
		if final := p.module.FindObjectsFinal(p.session); final != nil {
			err = errors.Join(err, fmt.Errorf("hsm: %w", final))
		}
	}()
	objects, _, err = p.module.FindObjects(p.session, 2) // two are as wrong as many
	if err != nil {
		return nil, fmt.Errorf("hsm: %w", err)
	}
	return objects, nil
}

func (p *Provider) attribute(object pkcs11.ObjectHandle, kind uint) ([]byte, error) {
	attrs, err := p.module.GetAttributeValue(p.session, object, []*pkcs11.Attribute{pkcs11.NewAttribute(kind, nil)})
	if err != nil {
		return nil, fmt.Errorf("hsm: attribute 0x%x: %w", kind, err)
	}
	if len(attrs) != 1 {
		return nil, fmt.Errorf("hsm: attribute 0x%x: %d values", kind, len(attrs))
	}
	return attrs[0].Value, nil
}

// privateKey finds the private key of keyID and its type.
func (p *Provider) privateKey(keyID string) (key pkcs11.ObjectHandle, keyType uint, id []byte, err error) {
	if id, err = hex.DecodeString(keyID); err != nil || len(id) == 0 {
		return 0, 0, nil, fmt.Errorf("%w: %q is not made by KeyID", ErrKeyNotFound, keyID)
	}
	objects, err := p.find(pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	if err != nil {
		return 0, 0, nil, err
	}
	if len(objects) != 1 {
		return 0, 0, nil, fmt.Errorf("%w %s: found %d", ErrKeyNotFound, keyID, len(objects))
	}
	for _, t := range []uint{pkcs11.CKK_EC, pkcs11.CKK_RSA, p.options.DSTU4145KeyType} {
		// comparing in the token avoids the byte order of CK_ULONG
		same, err := p.find(pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_ID, id), pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, t))
		if err != nil {
			return 0, 0, nil, err
		}
		if len(same) == 1 {
			return objects[0], t, id, nil
		}
	}
	return 0, 0, nil, fmt.Errorf("hsm: key %s: %w", keyID, pki.ErrUnsupportedProfile)
}

// publicKey returns the public key that goes with the private key id.
func (p *Provider) publicKey(id []byte, keyType uint) (crypto.PublicKey, error) {
	if keyType != pkcs11.CKK_EC && keyType != pkcs11.CKK_RSA {
		return p.certificateKey(id)
	}
	objects, err := p.find(pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY), pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	if err != nil {
		return nil, err
	}
	if len(objects) != 1 {
		return nil, fmt.Errorf("hsm: %d public keys for the key %x, want 1", len(objects), id)
	}
	if keyType == pkcs11.CKK_RSA {
		n, err := p.attribute(objects[0], pkcs11.CKA_MODULUS)
		if err != nil {
			return nil, err
		}
		e, err := p.attribute(objects[0], pkcs11.CKA_PUBLIC_EXPONENT)
		if err != nil {
			return nil, err
		}
		exponent := new(big.Int).SetBytes(e)
		if exponent.BitLen() > 31 || exponent.Sign() == 0 {
			return nil, fmt.Errorf("hsm: RSA exponent of %d bits", exponent.BitLen())
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}, nil
	}
	params, err := p.attribute(objects[0], pkcs11.CKA_EC_PARAMS)
	if err != nil {
		return nil, err
	}
	encoded, err := p.attribute(objects[0], pkcs11.CKA_EC_POINT)
	if err != nil {
		return nil, err
	}
	return ecPublicKey(params, encoded)
}

// certificateKey returns the DSTU 4145 key of the certificate id.
func (p *Provider) certificateKey(id []byte) (*pki.PublicKey, error) {
	objects, err := p.find(pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE), pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	if err != nil {
		return nil, err
	}
	if len(objects) != 1 {
		return nil, fmt.Errorf("hsm: %d certificates for the key %x, want 1", len(objects), id)
	}
	der, err := p.attribute(objects[0], pkcs11.CKA_VALUE)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("hsm: certificate of the key %x: %w", id, err)
	}
	return pki.ParsePublicKey(cert.RawSubjectPublicKeyInfo)
}

// ecPublicKey reads CKA_EC_PARAMS, the OID of a NIST curve, and CKA_EC_POINT,
// the uncompressed point in a DER OCTET STRING.
func ecPublicKey(params, encoded []byte) (*ecdsa.PublicKey, error) {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(params, &oid); err != nil || len(rest) != 0 {
		return nil, errors.New("hsm: the curve of the key is not given by its OID")
	}
	var curve elliptic.Curve
	switch oid.String() {
	case "1.2.840.10045.3.1.7":
		curve = elliptic.P256()
	case "1.3.132.0.34":
		curve = elliptic.P384()
	case "1.3.132.0.35":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("hsm: curve %v: %w", oid, x509.ErrUnsupportedAlgorithm)
	}
	var point []byte
	if rest, err := asn1.Unmarshal(encoded, &point); err != nil || len(rest) != 0 {
		return nil, errors.New("hsm: malformed CKA_EC_POINT")
	}
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("hsm: CKA_EC_POINT: %w", err)
	}
	return key, nil
}
