package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/h0rn3t/uacrypto/dstu4145"
)

// A KeyProvider signs with keys it does not give out: a remote signing
// service, a cloud key store or an HSM. The caller opens and closes the
// session it works in; the package holds nothing but the reference to a key.
// Implementations must be safe for the concurrency the caller uses them with.
type KeyProvider interface {
	// DescribeKey returns the public key of keyID and the profiles the
	// provider signs with it.
	DescribeKey(ctx context.Context, keyID string) (ProviderKey, error)

	// SignDigest signs digest, made with profile.DigestAlgorithm, with keyID and
	// profile alone, and returns the signature in the form that CMSSigner.Key
	// describes: r||s little-endian for DSTU 4145, a DER ECDSA-Sig-Value for
	// ECDSA, and the bytes of the signature for RSA. RSA-PSS takes a salt of the
	// digest length.
	SignDigest(ctx context.Context, keyID string, profile SignatureProfile, digest []byte) ([]byte, error)
}

// A ProviderKey is what a KeyProvider tells about a key.
type ProviderKey struct {
	Public   crypto.PublicKey // *dstu4145.PublicKey or *PublicKey, *ecdsa.PublicKey, or *rsa.PublicKey
	Profiles []SignatureProfile
}

// A ProviderSigner is a key of a KeyProvider as a crypto.Signer, for
// CMSSigner, IssueCertificate, IssueRevocationList, IssueOCSPResponse and
// OCSPRequestSigner. They check every signature it returns before using it,
// pass their context to the provider, and never try again, with another key,
// or with another algorithm.
type ProviderSigner struct {
	provider KeyProvider
	keyID    string
	key      ProviderKey
}

// A ProviderError reports a failure of a KeyProvider. Its text names the key
// and the operation only: what a provider says can hold PINs, tokens and
// addresses, and must not get into a log with the rest. Unwrap returns the
// error of the provider for errors.Is and errors.As.
type ProviderError struct {
	KeyID string
	Op    string // "describe" or "sign"
	Err   error
}

// Error returns the text without that of the provider.
func (e *ProviderError) Error() string {
	reason := "failed"
	switch {
	case errors.Is(e.Err, context.Canceled):
		reason = "was cancelled"
	case errors.Is(e.Err, context.DeadlineExceeded):
		reason = "timed out"
	case errors.Is(e.Err, ErrUnsupportedProfile):
		reason = "is not supported for the key"
	}
	return fmt.Sprintf("pki: key provider: %s %q %s", e.Op, e.KeyID, reason)
}

// Unwrap returns the error of the provider.
func (e *ProviderError) Unwrap() error { return e.Err }

// ErrUnsupportedProfile is returned for a signature that the provider does not
// make with the selected key.
var ErrUnsupportedProfile = errors.New("pki: the key does not sign with this profile")

// NewProviderSigner asks provider about keyID and returns its signer.
func NewProviderSigner(ctx context.Context, provider KeyProvider, keyID string) (*ProviderSigner, error) {
	key, err := provider.DescribeKey(ctx, keyID)
	if err != nil {
		return nil, &ProviderError{keyID, "describe", err}
	}
	switch k := key.Public.(type) {
	case *PublicKey:
		if k == nil || k.Key == nil {
			return nil, fmt.Errorf("pki: key provider gives no public key for %q", keyID)
		}
		key.Public = k.Key
	case *dstu4145.PublicKey, *ecdsa.PublicKey, *rsa.PublicKey:
	default:
		return nil, fmt.Errorf("pki: key provider gives a public key of type %T for %q", key.Public, keyID)
	}
	key.Profiles = slices.Clone(key.Profiles)
	return &ProviderSigner{provider, keyID, key}, nil
}

// Public returns the public key.
func (s *ProviderSigner) Public() crypto.PublicKey { return s.key.Public }

// Sign is SignContext without a context.
func (s *ProviderSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignContext(context.Background(), random, digest, opts)
}

// SignContext has the provider sign digest. opts are those the package itself
// passes: DSTUSignerOpts, a crypto.Hash, or *rsa.PSSOptions with a salt of the
// digest length. A profile that the key did not advertise is
// ErrUnsupportedProfile, without a call of the provider. The provider makes
// its own random numbers: random is not used.
func (s *ProviderSigner) SignContext(ctx context.Context, _ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	profile, err := s.profile(opts)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.key.Profiles, profile) {
		return nil, &ProviderError{s.keyID, "sign", fmt.Errorf("%w: %v", ErrUnsupportedProfile, profile)}
	}
	h, err := newDigest(profileSpecs[profile].digest, keyDKE(nil))
	if err != nil {
		return nil, err
	}
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("pki: digest of %d bytes for %v, want %d", len(digest), profile, h.Size())
	}
	if err := ctx.Err(); err != nil {
		return nil, &ProviderError{s.keyID, "sign", err}
	}
	signature, err := s.provider.SignDigest(ctx, s.keyID, profile, slices.Clone(digest))
	if err != nil {
		return nil, &ProviderError{s.keyID, "sign", err}
	}
	return signature, nil
}

// profile returns the profile that opts mean for the key of s.
func (s *ProviderSigner) profile(opts crypto.SignerOpts) (SignatureProfile, error) {
	family := familyRSA
	switch s.key.Public.(type) {
	case *dstu4145.PublicKey:
		if o, ok := opts.(DSTUSignerOpts); ok {
			if spec, err := o.Profile.spec(); err == nil && spec.family == familyDSTU {
				return o.Profile, nil
			}
		}
		return 0, fmt.Errorf("pki: options %T for a DSTU 4145 key: %w", opts, ErrUnsupportedProfile)
	case *ecdsa.PublicKey:
		family = familyECDSA
	}
	if o, ok := opts.(*rsa.PSSOptions); ok && family == familyRSA {
		if o.SaltLength != o.Hash.Size() && o.SaltLength != rsa.PSSSaltLengthEqualsHash {
			return 0, fmt.Errorf("pki: RSA-PSS with a salt of %d bytes: %w", o.SaltLength, ErrUnsupportedProfile)
		}
		family = familyRSAPSS
	}
	for p := ECDSASHA256; int(p) < len(profileSpecs); p++ {
		if spec := profileSpecs[p]; opts != nil && spec.family == family && spec.hash == opts.HashFunc() {
			return p, nil
		}
	}
	return 0, fmt.Errorf("pki: signature options %T: %w", opts, ErrUnsupportedProfile)
}
