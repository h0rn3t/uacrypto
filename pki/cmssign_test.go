package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/gost34311"
	"github.com/h0rn3t/uacrypto/kupyna"
	"github.com/h0rn3t/uacrypto/pki"
)

// party is a certificate with its key and the profile it signs with.
type party struct {
	cert    *x509.Certificate
	key     crypto.Signer
	profile pki.SignatureProfile
}

func (p party) signer() pki.CMSSigner {
	return pki.CMSSigner{Certificate: p.cert, Key: p.key, Profile: p.profile}
}

var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

// newPartyKey returns a key that profile fits and its SubjectPublicKeyInfo.
func newPartyKey(t *testing.T, profile pki.SignatureProfile) (crypto.Signer, []byte) {
	t.Helper()
	var key crypto.Signer
	var err error
	switch profile {
	case pki.DSTU4145GOST34311, pki.DSTU4145Kupyna256, pki.DSTU4145Kupyna512:
		k := newKey(t)
		return pki.NewDSTUSigner(k), marshalKey(t, k)
	case pki.ECDSASHA256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case pki.ECDSASHA384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case pki.ECDSASHA512:
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		key, err = testRSAKey()
	}
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return key, spki
}

// newParty issues a certificate named name for a new key; a nil issuer makes
// it self-signed. edit, when given, changes the template.
func newParty(t *testing.T, issuer *party, name string, profile pki.SignatureProfile, edit func(*x509.Certificate)) party {
	t.Helper()
	key, spki := newPartyKey(t, profile)
	tmpl := rootTemplate()
	tmpl.MaxPathLenZero, tmpl.MaxPathLen = false, -1
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber, tmpl.Subject = serial, pkix.Name{CommonName: name}
	if edit != nil {
		edit(tmpl)
	}
	parent, signer, signProfile := tmpl, key, profile
	if issuer != nil {
		parent, signer, signProfile = issuer.cert, issuer.key, issuer.profile
	}
	der, err := pki.IssueCertificate(t.Context(), rand.Reader, tmpl, parent, spki, signer, signProfile)
	if err != nil {
		t.Fatalf("IssueCertificate(%s, %v) error = %v", name, signProfile, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return party{cert, key, profile}
}

// spySigner is a crypto.Signer that records its calls and can spoil the
// signature.
type spySigner struct {
	crypto.Signer
	digests [][]byte
	edit    func(signature []byte) ([]byte, error)
}

func (s *spySigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.digests = append(s.digests, bytes.Clone(digest))
	signature, err := s.Signer.Sign(random, digest, opts)
	if err != nil || s.edit == nil {
		return signature, err
	}
	return s.edit(signature)
}

// testSignerInfo is a SignerInfo with its encoding.
type testSignerInfo struct {
	Raw                asn1.RawContent
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type testSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	Encap            asn1.RawValue
	Certificates     asn1.RawValue    `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue    `asn1:"optional,tag:1"`
	SignerInfos      []testSignerInfo `asn1:"set"`
}

func parseTestSignedData(t *testing.T, der []byte) testSignedData {
	t.Helper()
	var ci struct {
		Type asn1.ObjectIdentifier
		SD   testSignedData `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) != 0 {
		t.Fatalf("asn1.Unmarshal(SignedData) = %d bytes left, %v", len(rest), err)
	}
	return ci.SD
}

func createSignedData(t *testing.T, content []byte, opts pki.SignedDataOptions, signers ...pki.CMSSigner) []byte {
	t.Helper()
	der, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(content), signers, opts)
	if err != nil {
		t.Fatalf("CreateSignedData error = %v", err)
	}
	return der
}

// The key gets the hash of the DER signed attributes as a SET, not the hash
// of the content (RFC 5652, 5.4).
func TestCreateSignedDataExternalKey(t *testing.T) {
	content := []byte("договір")
	p := newParty(t, nil, "підписувач", pki.DSTU4145Kupyna256, nil)
	spy := &spySigner{Signer: p.key}
	der := createSignedData(t, content, pki.SignedDataOptions{}, pki.CMSSigner{Certificate: p.cert, Key: spy, Profile: p.profile})
	si := parseTestSignedData(t, der).SignerInfos[0]
	want := kupyna.Sum256(append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...))
	if len(spy.digests) != 1 || !bytes.Equal(spy.digests[0], want[:]) {
		t.Errorf("the key signed %x, want one digest %x", spy.digests, want)
	}
	if _, _, err := pki.VerifySignedData(der, nil, nil); err != nil {
		t.Errorf("VerifySignedData error = %v", err)
	}

	other := newParty(t, nil, "інший", pki.DSTU4145Kupyna256, nil)
	spy = &spySigner{Signer: other.key}
	for name, s := range map[string]pki.CMSSigner{
		"key of another certificate": {Certificate: p.cert, Key: spy, Profile: p.profile},
		"profile of another key":     {Certificate: other.cert, Key: spy, Profile: pki.ECDSASHA256},
		"no profile":                 {Certificate: other.cert, Key: spy},
		"no key":                     {Certificate: other.cert, Profile: other.profile},
		"no certificate":             {Key: spy, Profile: other.profile},
	} {
		if der, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(content), []pki.CMSSigner{s}, pki.SignedDataOptions{}); err == nil || der != nil {
			t.Errorf("CreateSignedData(%s) = %d bytes, %v, want an error", name, len(der), err)
		}
	}
	if len(spy.digests) != 0 {
		t.Errorf("a rejected key signed %d digests", len(spy.digests))
	}
}

func TestCreateSignedDataBadProviderAnswer(t *testing.T) {
	errProvider := errors.New("provider failed")
	for _, profile := range []pki.SignatureProfile{pki.DSTU4145GOST34311, pki.ECDSASHA256, pki.RSAPSSSHA256} {
		p := newParty(t, nil, "підписувач", profile, nil)
		tests := []struct {
			name string
			edit func([]byte) ([]byte, error)
			want error
		}{
			{"changed", func(s []byte) ([]byte, error) { s[len(s)-1] ^= 1; return s, nil }, pki.ErrInvalidSignature},
			{"short", func(s []byte) ([]byte, error) { return s[:len(s)-2], nil }, pki.ErrInvalidSignature},
			{"empty", func([]byte) ([]byte, error) { return nil, nil }, pki.ErrInvalidSignature},
			{"error", func([]byte) ([]byte, error) { return nil, errProvider }, errProvider},
		}
		for _, tt := range tests {
			s := pki.CMSSigner{Certificate: p.cert, Key: &spySigner{Signer: p.key, edit: tt.edit}, Profile: profile}
			der, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(nil), []pki.CMSSigner{s}, pki.SignedDataOptions{})
			if !errors.Is(err, tt.want) || der != nil {
				t.Errorf("CreateSignedData(%v, %s answer) = %d bytes, %v, want %v", profile, tt.name, len(der), err, tt.want)
			}
		}
	}
}

func TestDSTUSignerRejects(t *testing.T) {
	s := pki.NewDSTUSigner(newKey(t))
	digest := make([]byte, 32)
	for name, opts := range map[string]crypto.SignerOpts{
		"crypto.Hash": crypto.SHA256, "ECDSA profile": pki.DSTUSignerOpts{Profile: pki.ECDSASHA256},
		"no profile": pki.DSTUSignerOpts{}, "64-byte digest": pki.DSTUSignerOpts{Profile: pki.DSTU4145Kupyna512},
	} {
		if sig, err := s.Sign(rand.Reader, digest, opts); err == nil {
			t.Errorf("Sign(%s) = %x, want an error", name, sig)
		}
	}
}

func TestCreateSignedDataTwoSigners(t *testing.T) {
	content := []byte("акт приймання")
	first := newParty(t, nil, "перший", pki.DSTU4145Kupyna256, nil)
	second := newParty(t, nil, "другий", pki.DSTU4145GOST34311, nil)
	for _, detached := range []bool{false, true} {
		der := createSignedData(t, content, pki.SignedDataOptions{Detached: detached}, first.signer(), second.signer())
		var outside []byte
		if detached {
			outside = content
		}
		got, signers, err := pki.VerifySignedData(der, outside, nil)
		if err != nil || !bytes.Equal(got, content) || len(signers) != 2 {
			t.Fatalf("VerifySignedData(detached %v) = %q, %d signers, %v", detached, got, len(signers), err)
		}
		if bytes.Contains(der, content) == detached {
			t.Errorf("detached %v, but the content is there: %v", detached, !detached)
		}
		sd := parseTestSignedData(t, der)
		algs := map[string]bool{}
		for _, a := range sd.DigestAlgorithms {
			algs[a.Algorithm.String()] = true
		}
		if len(algs) != 2 || !algs[oidGOST34311.String()] || !algs[oidKupyna256Hash.String()] || sd.Version != 1 {
			t.Errorf("version %d, digest algorithms %v, want 1 and GOST 34.311 with Kupyna-256", sd.Version, algs)
		}
	}

	failing := second.signer()
	failing.Key = &spySigner{Signer: second.key, edit: func([]byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF }}
	der, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(content), []pki.CMSSigner{first.signer(), failing}, pki.SignedDataOptions{})
	if !errors.Is(err, io.ErrUnexpectedEOF) || der != nil {
		t.Errorf("CreateSignedData with a failing second key = %d bytes, %v, want its error alone", len(der), err)
	}
	if _, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(content), nil, pki.SignedDataOptions{}); err == nil {
		t.Error("CreateSignedData without signers succeeded")
	}
}

func TestCreateSignedDataDigest(t *testing.T) {
	content := []byte("великий файл")
	gostSigner := newParty(t, nil, "ГОСТ", pki.DSTU4145GOST34311, nil)
	spy := &spySigner{Signer: gostSigner.key}
	gost := pki.CMSSigner{Certificate: gostSigner.cert, Key: spy, Profile: gostSigner.profile}
	kup := newParty(t, nil, "Купина", pki.DSTU4145Kupyna256, nil).signer()

	gostSum, kupynaSum := gost34311.Sum(content), kupyna.Sum256(content)
	dke, otherDKE := dstu9311.DKE1(), dstu9311.GOST34311ExampleSbox()
	gostDigest := pki.ContentDigest{Algorithm: oidGOST34311, DKE: &dke, Sum: gostSum[:]}
	kupynaDigest := pki.ContentDigest{Algorithm: pki.DSTU4145Kupyna256.DigestAlgorithm(), Sum: kupynaSum[:]}

	der, err := pki.CreateSignedDataDigest(t.Context(), rand.Reader, []pki.ContentDigest{gostDigest, kupynaDigest}, []pki.CMSSigner{gost, kup}, pki.SignedDataOptions{})
	if err != nil {
		t.Fatalf("CreateSignedDataDigest error = %v", err)
	}
	if _, signers, err := pki.VerifySignedData(der, content, nil); err != nil || len(signers) != 2 {
		t.Errorf("VerifySignedData = %d signers, %v, want 2", len(signers), err)
	}
	single, err := pki.CreateSignedDataDigest(t.Context(), rand.Reader, []pki.ContentDigest{gostDigest}, []pki.CMSSigner{gost}, pki.SignedDataOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.VerifySignedDataDigest(single, gostSum[:], nil); err != nil {
		t.Errorf("VerifySignedDataDigest error = %v", err)
	}
	if _, err := pki.VerifySignedDataDigest(single, kupynaSum[:], nil); !errors.Is(err, pki.ErrInvalidSignature) {
		t.Errorf("VerifySignedDataDigest(another digest) error = %v, want ErrInvalidSignature", err)
	}

	spy.digests = nil
	for name, digests := range map[string][]pki.ContentDigest{
		"none":            nil,
		"another profile": {kupynaDigest},
		"no DKE":          {{Algorithm: oidGOST34311, Sum: gostSum[:]}},
		"another DKE":     {{Algorithm: oidGOST34311, DKE: &otherDKE, Sum: gostSum[:]}},
		"short":           {{Algorithm: oidGOST34311, DKE: &dke, Sum: gostSum[:31]}},
		"long":            {{Algorithm: oidGOST34311, DKE: &dke, Sum: append(gostSum[:], 0)}},
		"twice":           {gostDigest, gostDigest},
		"DKE of Kupyna":   {gostDigest, {Algorithm: kupynaDigest.Algorithm, DKE: &dke, Sum: kupynaSum[:]}},
		"unknown":         {gostDigest, {Algorithm: asn1.ObjectIdentifier{1, 2, 3}, Sum: kupynaSum[:]}},
	} {
		if der, err := pki.CreateSignedDataDigest(t.Context(), rand.Reader, digests, []pki.CMSSigner{gost}, pki.SignedDataOptions{}); err == nil || der != nil {
			t.Errorf("CreateSignedDataDigest(%s) = %d bytes, %v, want an error", name, len(der), err)
		}
	}
	if len(spy.digests) != 0 {
		t.Errorf("the key signed %d times over bad digests", len(spy.digests))
	}
}

// zeros is an endless non-seekable reader of zero bytes in short chunks.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	n := min(len(p), 1000)
	clear(p[:n])
	return n, nil
}

func TestCreateSignedDataStream(t *testing.T) {
	p := newParty(t, nil, "підписувач", pki.ECDSASHA256, nil)
	signers := []pki.CMSSigner{p.signer(), newParty(t, nil, "другий", pki.DSTU4145Kupyna256, nil).signer()}
	content := bytes.Repeat([]byte("0123456789"), 500)
	der, err := pki.CreateSignedData(t.Context(), rand.Reader, iotest.OneByteReader(bytes.NewReader(content)), signers, pki.SignedDataOptions{Detached: true})
	if err != nil {
		t.Fatalf("CreateSignedData(one byte at a time) error = %v", err)
	}
	if _, got, err := pki.VerifySignedData(der, content, nil); err != nil || len(got) != 2 {
		t.Errorf("VerifySignedData = %d signers, %v, want 2", len(got), err)
	}

	broken := errors.New("disk")
	if der, err := pki.CreateSignedData(t.Context(), rand.Reader, io.MultiReader(bytes.NewReader(content), iotest.ErrReader(broken)), signers, pki.SignedDataOptions{Detached: true}); !errors.Is(err, broken) || der != nil {
		t.Errorf("CreateSignedData(failing reader) = %d bytes, %v, want %v", len(der), err, broken)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if der, err := pki.CreateSignedData(ctx, rand.Reader, zeros{}, signers, pki.SignedDataOptions{Detached: true}); !errors.Is(err, context.Canceled) || der != nil {
		t.Errorf("CreateSignedData(cancelled) = %d bytes, %v, want context.Canceled", len(der), err)
	}

	size := int64(len(content))
	for limit, ok := range map[int64]bool{size: true, size - 1: false, 1<<63 - 1: true, -1: false} {
		der, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(content), signers, pki.SignedDataOptions{MaxEmbeddedContent: limit})
		if (err == nil) != ok || (der != nil) != ok {
			t.Errorf("CreateSignedData(%d bytes, limit %d) = %d bytes, %v, want success %v", size, limit, len(der), err, ok)
		}
	}
	// the default limit stops an endless attached content; nothing limits a detached one
	if _, err := pki.CreateSignedData(t.Context(), rand.Reader, io.LimitReader(zeros{}, 64<<20+1), []pki.CMSSigner{p.signer()}, pki.SignedDataOptions{}); err == nil {
		t.Error("CreateSignedData embedded 64 MiB and one byte")
	}
	if got, _, err := pki.VerifySignedData(createSignedData(t, []byte{}, pki.SignedDataOptions{}, p.signer()), nil, nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("VerifySignedData(attached empty content) = %v, %v, want an empty content", got, err)
	}
}

// Signing 32 MiB detached must allocate no more than signing 1 MiB does,
// apart from noise.
func TestCreateSignedDataDetachedMemory(t *testing.T) {
	p := newParty(t, nil, "підписувач", pki.ECDSASHA256, nil)
	allocated := func(size int64) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := pki.CreateSignedData(t.Context(), rand.Reader, io.LimitReader(zeros{}, size), []pki.CMSSigner{p.signer()}, pki.SignedDataOptions{Detached: true}); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(1<<20), allocated(32<<20)
	t.Logf("1 MiB: %d bytes allocated, 32 MiB: %d", small, large)
	if large > small+256<<10 {
		t.Errorf("signing 32 MiB allocated %d bytes, 1 MiB %d: memory grows with the content", large, small)
	}
}

func attributeValues(t *testing.T, set asn1.RawValue) map[string][]byte {
	t.Helper()
	values := map[string][]byte{}
	if set.FullBytes == nil {
		return values
	}
	var attrs []attribute
	if _, err := asn1.UnmarshalWithParams(append([]byte{0x31}, set.FullBytes[1:]...), &attrs, "set"); err != nil {
		t.Fatal(err)
	}
	for _, a := range attrs {
		values[a.Type.String()] = a.Values.Bytes
	}
	return values
}

func TestCreateSignedDataAttributes(t *testing.T) {
	p := newParty(t, nil, "підписувач", pki.DSTU4145Kupyna256, nil)
	reason, note := asn1.ObjectIdentifier{1, 2, 3, 4}, asn1.ObjectIdentifier{1, 2, 3, 5}
	s := p.signer()
	s.SignedAttributes = []pki.CMSAttribute{{Type: reason, Values: [][]byte{mustMarshal(t, "zeta"), mustMarshal(t, "alfa")}}}
	s.UnsignedAttributes = []pki.CMSAttribute{{Type: note, Values: [][]byte{mustMarshal(t, 5)}}}
	der := createSignedData(t, []byte("x"), pki.SignedDataOptions{}, s)
	si := parseTestSignedData(t, der).SignerInfos[0]
	signed, unsigned := attributeValues(t, si.SignedAttrs), attributeValues(t, si.UnsignedAttrs)
	if got, want := signed[reason.String()], append(mustMarshal(t, "alfa"), mustMarshal(t, "zeta")...); !bytes.Equal(got, want) {
		t.Errorf("signed attribute = %x, want the values in the order of DER, %x", got, want)
	}
	if got := unsigned[note.String()]; !bytes.Equal(got, mustMarshal(t, 5)) || len(unsigned) != 1 || unsigned[reason.String()] != nil || signed[note.String()] != nil {
		t.Errorf("unsigned attributes = %x, want %v alone", unsigned, note)
	}
	if _, _, err := pki.VerifySignedData(der, nil, nil); err != nil {
		t.Errorf("VerifySignedData error = %v", err)
	}
	// alfa becomes alfb: the attribute stays well formed, the signature does not cover it
	if _, _, err := pki.VerifySignedData(bytes.Replace(der, []byte("alfa"), []byte("alfb"), 1), nil, nil); !errors.Is(err, pki.ErrInvalidSignature) {
		t.Errorf("VerifySignedData(changed signed attribute) error = %v, want ErrInvalidSignature", err)
	}

	valid := mustMarshal(t, 1)
	for name, attrs := range map[string][]pki.CMSAttribute{
		"messageDigest":        {{Type: oidMessageDigest, Values: [][]byte{mustMarshal(t, make([]byte, 32))}}},
		"contentType":          {{Type: oidContentType, Values: [][]byte{mustMarshal(t, oidData)}}},
		"signingTime":          {{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}, Values: [][]byte{valid}}},
		"signingCertificateV2": {{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}, Values: [][]byte{valid}}},
		"signature time-stamp": {{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}, Values: [][]byte{valid}}},
		"certValues":           {{Type: oidCertValues, Values: [][]byte{valid}}},
		"twice":                {{Type: reason, Values: [][]byte{valid}}, {Type: reason, Values: [][]byte{valid}}},
		"no values":            {{Type: reason}},
		"empty value":          {{Type: reason, Values: [][]byte{{}}}},
		"trailing data":        {{Type: reason, Values: [][]byte{append(bytes.Clone(valid), 0)}}},
		"two in one":           {{Type: reason, Values: [][]byte{slices.Concat(valid, valid)}}},
		"indefinite length":    {{Type: reason, Values: [][]byte{{0x30, 0x80, 0x00, 0x00}}}},
		"long length form":     {{Type: reason, Values: [][]byte{{0x02, 0x81, 0x01, 0x05}}}},
		"padded INTEGER":       {{Type: reason, Values: [][]byte{{0x30, 0x04, 0x02, 0x02, 0x00, 0x05}}}},
		"BOOLEAN 1":            {{Type: reason, Values: [][]byte{{0x01, 0x01, 0x01}}}},
		"unsorted SET":         {{Type: reason, Values: [][]byte{{0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}}}},
		"NULL with content":    {{Type: reason, Values: [][]byte{{0x05, 0x01, 0x00}}}},
		"chunked string":       {{Type: reason, Values: [][]byte{{0x24, 0x03, 0x04, 0x01, 0x00}}}},
		"primitive SEQUENCE":   {{Type: reason, Values: [][]byte{{0x10, 0x00}}}},
	} {
		for _, unsigned := range []bool{false, true} {
			s := p.signer()
			if unsigned {
				s.UnsignedAttributes = attrs
			} else {
				s.SignedAttributes = attrs
			}
			if _, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(nil), []pki.CMSSigner{s}, pki.SignedDataOptions{}); err == nil {
				t.Errorf("CreateSignedData(attribute %s, unsigned %v) error = nil", name, unsigned)
			}
		}
	}
}

func TestCreateSignedDataEvidence(t *testing.T) {
	root := newParty(t, nil, "корінь", pki.DSTU4145GOST34311, nil)
	leaf := newParty(t, &root, "підписувач", pki.DSTU4145Kupyna256, func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature
	})
	now := time.Now().UTC().Truncate(time.Second)
	rawCRL, err := pki.IssueRevocationList(t.Context(), rand.Reader, &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, root.cert, root.key, root.profile)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(rawCRL)
	if err != nil {
		t.Fatal(err)
	}
	der := createSignedData(t, []byte("x"), pki.SignedDataOptions{
		Certificates: []*x509.Certificate{root.cert, leaf.cert}, RevocationLists: []*x509.RevocationList{crl},
	}, leaf.signer())
	_, signers, err := pki.VerifySignedData(der, nil, nil)
	if err != nil {
		t.Fatalf("VerifySignedData error = %v", err)
	}
	certs, err := pki.ParseCertificateBundle(der)
	if err != nil || len(certs) != 2 || !slices.ContainsFunc(certs, root.cert.Equal) || !slices.ContainsFunc(certs, leaf.cert.Equal) {
		t.Errorf("ParseCertificateBundle = %d certificates, %v, want the signer and the root once each", len(certs), err)
	}
	crls, err := pki.ParseSignedDataRevocationLists(der)
	if err != nil || len(crls) != 1 || !bytes.Equal(crls[0].Raw, rawCRL) {
		t.Fatalf("ParseSignedDataRevocationLists = %d CRLs, %v, want the one given", len(crls), err)
	}
	if _, err := pki.ParseRevocationList(crls[0].Raw, root.cert); err != nil {
		t.Errorf("ParseRevocationList(CRL of the SignedData) error = %v", err)
	}
	// the embedded root is a link of the path, never its trusted end
	if path, err := pki.VerifyCertificate(signers[0].Certificate, pki.VerifyOptions{Intermediates: certs}); !errors.Is(err, pki.ErrUntrusted) {
		t.Errorf("VerifyCertificate without roots = %v, %v, want ErrUntrusted", subjects(path), err)
	}
	if _, err := pki.VerifyCertificate(signers[0].Certificate, pki.VerifyOptions{Roots: []*x509.Certificate{root.cert}, Intermediates: certs}); err != nil {
		t.Errorf("VerifyCertificate with the root trusted error = %v", err)
	}
	for name, opts := range map[string]pki.SignedDataOptions{
		"nil certificate": {Certificates: []*x509.Certificate{nil}}, "template": {Certificates: []*x509.Certificate{{}}}, "nil CRL": {RevocationLists: []*x509.RevocationList{nil}},
	} {
		if _, err := pki.CreateSignedData(t.Context(), rand.Reader, bytes.NewReader(nil), []pki.CMSSigner{leaf.signer()}, opts); err == nil {
			t.Errorf("CreateSignedData(%s) error = nil", name)
		}
	}
}

func TestAddSigners(t *testing.T) {
	content := []byte("договір")
	added := newParty(t, nil, "другий", pki.DSTU4145GOST34311, nil)
	path := newTestPath(t, "")
	bes, err := pki.SignData(rand.Reader, content, path.leaf.key, path.leaf.cert, pki.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detached, err := pki.SignData(rand.Reader, content, path.leaf.key, path.leaf.cert, pki.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	cadesT := path.cadesT(t, content, false)
	cas := []*x509.Certificate{path.ca.cert, path.root.cert}
	long, err := pki.AddValidationData(t.Context(), cadesT, cas, &pki.OCSPClient{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name            string
		signed, outside []byte
	}{{"BES", bes, nil}, {"detached BES", detached, content}, {"BER", toBER(t, bes), nil}, {"CAdES-T", cadesT, nil}, {"CAdES-X Long", long, nil}} {
		input := bytes.Clone(tt.signed)
		_, before, err := pki.VerifySignedData(tt.signed, tt.outside, cas)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pki.AddSigners(t.Context(), rand.Reader, tt.signed, tt.outside, cas, []pki.CMSSigner{added.signer()}, pki.SignedDataOptions{Certificates: []*x509.Certificate{path.root.cert}})
		if err != nil {
			t.Fatalf("AddSigners(%s) error = %v", tt.name, err)
		}
		if !bytes.Equal(tt.signed, input) {
			t.Errorf("AddSigners(%s) changed its input", tt.name)
		}
		_, signers, err := pki.VerifySignedData(out, tt.outside, cas)
		if err != nil || len(signers) != 2 {
			t.Fatalf("VerifySignedData(AddSigners(%s)) = %d signers, %v", tt.name, len(signers), err)
		}
		old := signers[slices.IndexFunc(signers, func(s pki.Signer) bool { return s.Certificate.Equal(path.leaf.cert) })]
		if (old.TimeStamp == nil) != (before[0].TimeStamp == nil) || len(old.Chain) != len(before[0].Chain) || len(old.OCSP) != len(before[0].OCSP) {
			t.Errorf("AddSigners(%s): the first signer lost evidence: %+v, want %+v", tt.name, old, before[0])
		}
		sd := parseTestSignedData(t, out)
		if len(sd.DigestAlgorithms) != 2 {
			t.Errorf("AddSigners(%s): %d digest algorithms, want 2", tt.name, len(sd.DigestAlgorithms))
		}
		if tt.name != "BER" {
			raw := parseTestSignedData(t, tt.signed).SignerInfos[0].Raw
			if !slices.ContainsFunc(sd.SignerInfos, func(si testSignerInfo) bool { return bytes.Equal(si.Raw, raw) }) {
				t.Errorf("AddSigners(%s) changed the bytes of the first SignerInfo", tt.name)
			}
		}
	}

	otherOID := asn1.ObjectIdentifier{1, 2, 3, 4}
	withAttribute := func(oid asn1.ObjectIdentifier) []byte { // an unsigned attribute that only its OID names
		s := party{path.leaf.cert, pki.NewDSTUSigner(path.leaf.key), pki.DSTU4145Kupyna256}.signer()
		s.UnsignedAttributes = []pki.CMSAttribute{{Type: otherOID, Values: [][]byte{mustMarshal(t, 1)}}}
		der := createSignedData(t, content, pki.SignedDataOptions{}, s)
		from, to := mustMarshal(t, attribute{otherOID, asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshal(t, 1)}}),
			mustMarshal(t, attribute{oid, asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshal(t, 1)}})
		sd := parseTestSignedData(t, der)
		si := sd.SignerInfos[0]
		attrs := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: to})
		if !bytes.Contains(si.UnsignedAttrs.FullBytes, from) {
			t.Fatal("the attribute is not where the test looks for it")
		}
		si.Raw, si.UnsignedAttrs = nil, asn1.RawValue{FullBytes: attrs}
		sd.SignerInfos[0] = si
		return mustMarshal(t, struct {
			Type asn1.ObjectIdentifier
			SD   testSignedData `asn1:"explicit,tag:0"`
		}{oidSignedData, sd})
	}
	tampered := bytes.Clone(bes)
	tampered[len(tampered)-1] ^= 1
	spy := &spySigner{Signer: added.key}
	for _, tt := range []struct {
		name            string
		signed, outside []byte
	}{
		{"altered content", detached, []byte("договiр")},
		{"no content", detached, nil},
		{"content given twice", bes, content},
		{"bad signature", tampered, nil},
		{"archive time-stamp", withAttribute(asn1.ObjectIdentifier{0, 4, 0, 1733, 2, 4}), nil},
		{"archive time-stamp v2", withAttribute(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 48}), nil},
		{"CAdES-T in BER", toBER(t, cadesT), nil},
		{"time-stamp token", readTestdata(t, "tsa-tax-gost.p7s"), nil},
		{"not CMS", []byte("x"), nil},
	} {
		s := pki.CMSSigner{Certificate: added.cert, Key: spy, Profile: added.profile}
		input := bytes.Clone(tt.signed)
		if out, err := pki.AddSigners(t.Context(), rand.Reader, tt.signed, tt.outside, cas, []pki.CMSSigner{s}, pki.SignedDataOptions{}); err == nil || out != nil {
			t.Errorf("AddSigners(%s) = %d bytes, %v, want an error", tt.name, len(out), err)
		}
		if !bytes.Equal(tt.signed, input) {
			t.Errorf("AddSigners(%s) changed its input", tt.name)
		}
	}
	if len(spy.digests) != 0 {
		t.Errorf("the new key signed %d times next to signatures that must not be extended", len(spy.digests))
	}
	// the same document with another unsigned attribute is extended: it is the archive time-stamp that stops it
	if _, err := pki.AddSigners(t.Context(), rand.Reader, withAttribute(asn1.ObjectIdentifier{1, 2, 3, 9}), nil, cas, []pki.CMSSigner{added.signer()}, pki.SignedDataOptions{}); err != nil {
		t.Errorf("AddSigners(another unsigned attribute) error = %v", err)
	}
}

// Real CAdES-X Long signatures of the ЦЗО examples keep their evidence next
// to a new signer.
func TestAddSignersCZO(t *testing.T) {
	added := newParty(t, nil, "другий", pki.DSTU4145Kupyna256, nil)
	bundle := []*x509.Certificate{readCert(t, "czo-test-tsa.der"), readCert(t, "czo-test-ocsp-ca.der"), readCert(t, "czo-test-ocsp-root.der")}
	for _, file := range []string{"czo-test-t-kupyna.p7s", "czo-test-xlong-gost.p7s", "czo-test-xlong-full-kupyna.p7s"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			signed := readTestdata(t, file)
			_, before, err := pki.VerifySignedData(signed, nil, bundle)
			if err != nil {
				t.Fatalf("VerifySignedData(%s) error = %v", file, err)
			}
			out, err := pki.AddSigners(t.Context(), rand.Reader, signed, nil, bundle, []pki.CMSSigner{added.signer()}, pki.SignedDataOptions{})
			if err != nil {
				t.Fatalf("AddSigners(%s) error = %v", file, err)
			}
			_, signers, err := pki.VerifySignedData(out, nil, bundle)
			if err != nil || len(signers) != 2 {
				t.Fatalf("VerifySignedData(AddSigners(%s)) = %d signers, %v", file, len(signers), err)
			}
			old := signers[slices.IndexFunc(signers, func(s pki.Signer) bool { return s.Certificate.Equal(before[0].Certificate) })]
			if !old.TimeStamp.Time.Equal(before[0].TimeStamp.Time) || len(old.Chain) != len(before[0].Chain) || len(old.OCSP) != len(before[0].OCSP) {
				t.Errorf("AddSigners(%s): the evidence is %+v, want %+v", file, old, before[0])
			}
		})
	}
}

func TestMixedProfiles(t *testing.T) {
	content := []byte("mixed")
	profiles := []pki.SignatureProfile{
		pki.DSTU4145GOST34311, pki.DSTU4145Kupyna256, pki.DSTU4145Kupyna512, pki.ECDSASHA256, pki.ECDSASHA384, pki.ECDSASHA512,
		pki.RSASHA256, pki.RSASHA384, pki.RSASHA512, pki.RSAPSSSHA256, pki.RSAPSSSHA384, pki.RSAPSSSHA512,
	}
	var signers []pki.CMSSigner
	for _, p := range profiles {
		signers = append(signers, newParty(t, nil, p.String(), p, nil).signer())
	}
	der := createSignedData(t, content, pki.SignedDataOptions{}, signers...)
	_, got, err := pki.VerifySignedData(der, nil, nil)
	if err != nil || len(got) != len(profiles) {
		t.Fatalf("VerifySignedData = %d signers, %v, want %d", len(got), err, len(profiles))
	}
	names := map[string]bool{}
	for _, s := range got {
		names[s.Certificate.Subject.CommonName] = true
	}
	if len(names) != len(profiles) {
		t.Errorf("signers %v, want one for each profile", names)
	}
}

// Every conflict keeps the signature value itself valid for the profile the
// signer used, so only the check of the identifiers can refuse it.
func TestProfileConflicts(t *testing.T) {
	content := []byte("conflict")
	sha256OID, sha384OID := pki.ECDSASHA256.DigestAlgorithm(), pki.ECDSASHA384.DigestAlgorithm()
	null := asn1.NullRawValue
	pss := func(hash, mgfHash asn1.ObjectIdentifier, salt, trailer int) pkix.AlgorithmIdentifier {
		type algorithm = pkix.AlgorithmIdentifier
		params := struct {
			Hash    algorithm `asn1:"explicit,tag:0"`
			MGF     algorithm `asn1:"explicit,tag:1"`
			Salt    int       `asn1:"explicit,tag:2"`
			Trailer int       `asn1:"optional,explicit,tag:3,default:1"`
		}{algorithm{Algorithm: hash, Parameters: null},
			algorithm{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: mustMarshal(t, algorithm{Algorithm: mgfHash, Parameters: null})}},
			salt, trailer}
		return algorithm{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, Parameters: asn1.RawValue{FullBytes: mustMarshal(t, params)}}
	}
	rsaPKCS1 := func(last int) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, last}, Parameters: null}
	}
	tests := []struct {
		name    string
		profile pki.SignatureProfile
		digest  asn1.ObjectIdentifier // nil: as signed
		alg     pkix.AlgorithmIdentifier
		ok      bool
	}{
		{"PSS as signed", pki.RSAPSSSHA256, nil, pss(sha256OID, sha256OID, 32, 1), true},
		{"PSS salt length", pki.RSAPSSSHA256, nil, pss(sha256OID, sha256OID, 20, 1), false},
		{"PSS zero salt", pki.RSAPSSSHA256, nil, pss(sha256OID, sha256OID, 0, 1), false},
		{"PSS MGF1 digest", pki.RSAPSSSHA256, nil, pss(sha256OID, sha384OID, 32, 1), false},
		{"PSS digest", pki.RSAPSSSHA256, nil, pss(sha384OID, sha384OID, 32, 1), false},
		{"PSS trailer", pki.RSAPSSSHA256, nil, pss(sha256OID, sha256OID, 32, 2), false},
		{"PSS without parameters", pki.RSAPSSSHA256, nil, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}}, false},
		{"PSS named PKCS #1", pki.RSAPSSSHA256, nil, rsaPKCS1(11), false},
		{"PKCS #1 named PSS", pki.RSASHA256, nil, pss(sha256OID, sha256OID, 32, 1), false},
		{"bare rsaEncryption", pki.RSASHA256, nil, rsaPKCS1(1), true}, // RFC 3370, 3.2
		{"PKCS #1 with SHA-384", pki.RSASHA256, nil, rsaPKCS1(12), false},
		{"digest algorithm", pki.RSASHA256, sha384OID, rsaPKCS1(11), false},
		{"ECDSA with SHA-384", pki.ECDSASHA256, nil, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}}, false},
		{"ECDSA key under RSA", pki.ECDSASHA256, nil, rsaPKCS1(11), false},
		{"ECDSA key under DSTU 4145", pki.ECDSASHA256, nil, pkix.AlgorithmIdentifier{Algorithm: oidLE}, false},
		{"DSTU 4145 key under ECDSA", pki.DSTU4145GOST34311, nil, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, false},
		{"DSTU 4145 key under the ONB identifier", pki.DSTU4145GOST34311, nil, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 1, 2}}, false},
	}
	for _, tt := range tests {
		p := newParty(t, nil, "підписувач", tt.profile, nil)
		sd := parseTestSignedData(t, createSignedData(t, content, pki.SignedDataOptions{}, p.signer()))
		si := sd.SignerInfos[0]
		si.Raw, si.SignatureAlgorithm = nil, tt.alg
		si.SignedAttrs = asn1.RawValue{FullBytes: si.SignedAttrs.FullBytes}
		if tt.digest != nil {
			si.DigestAlgorithm.Algorithm = tt.digest
		}
		sd.SignerInfos[0] = si
		der := mustMarshal(t, struct {
			Type asn1.ObjectIdentifier
			SD   testSignedData `asn1:"explicit,tag:0"`
		}{oidSignedData, sd})
		if _, _, err := pki.VerifySignedData(der, nil, nil); (err == nil) != tt.ok {
			t.Errorf("VerifySignedData(%s) error = %v, want success %v", tt.name, err, tt.ok)
		}
	}
}

func TestMixedChains(t *testing.T) {
	root := newParty(t, nil, "ECDSA root", pki.ECDSASHA384, nil)
	mid := newParty(t, &root, "RSA CA", pki.RSAPSSSHA256, nil)
	low := newParty(t, &mid, "DSTU CA", pki.DSTU4145Kupyna256, nil)
	leaf := newParty(t, &low, "leaf", pki.RSASHA512, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature })
	opts := pki.VerifyOptions{Roots: []*x509.Certificate{root.cert}, Intermediates: []*x509.Certificate{mid.cert, low.cert}, KeyUsage: x509.KeyUsageDigitalSignature}
	path, err := pki.VerifyCertificate(leaf.cert, opts)
	if want := []string{"leaf", "DSTU CA", "RSA CA", "ECDSA root"}; err != nil || !slices.Equal(subjects(path), want) {
		t.Fatalf("VerifyCertificate = %v, %v, want %v", subjects(path), err, want)
	}
	// crypto/x509 checks the links it knows
	if err := mid.cert.CheckSignatureFrom(root.cert); err != nil {
		t.Errorf("crypto/x509: the ECDSA signature: %v", err)
	}
	if err := low.cert.CheckSignatureFrom(mid.cert); err != nil {
		t.Errorf("crypto/x509: the RSA-PSS signature: %v", err)
	}

	late := opts
	late.Time = time.Now().Add(48 * time.Hour)
	if _, err := pki.VerifyCertificate(leaf.cert, late); !errors.Is(err, pki.ErrExpired) {
		t.Errorf("VerifyCertificate(in two days) error = %v, want ErrExpired", err)
	}
	stranger := newParty(t, nil, "ECDSA root", pki.ECDSASHA384, nil) // the name of the root, another key
	untrusted := opts
	untrusted.Roots = []*x509.Certificate{stranger.cert}
	untrusted.Intermediates = append(untrusted.Intermediates, root.cert)
	if _, err := pki.VerifyCertificate(leaf.cert, untrusted); !errors.Is(err, pki.ErrUntrusted) {
		t.Errorf("VerifyCertificate(another root) error = %v, want ErrUntrusted", err)
	}
	// a certificate issued by one that is not a CA
	fake := newParty(t, &leaf, "fake", pki.ECDSASHA256, nil)
	opts.Intermediates = append(opts.Intermediates, leaf.cert)
	opts.KeyUsage = 0
	if _, err := pki.VerifyCertificate(fake.cert, opts); !errors.Is(err, pki.ErrUntrusted) {
		t.Errorf("VerifyCertificate(issued by a leaf) error = %v, want ErrUntrusted", err)
	}
	for _, p := range []struct{ child, issuer party }{{mid, root}, {low, mid}, {leaf, low}} {
		raw := bytes.Clone(p.child.cert.Raw)
		raw[len(raw)-1] ^= 1
		changed := *p.child.cert
		changed.Raw = raw
		if err := pki.CheckCertificateSignature(&changed, p.issuer.cert); err == nil {
			t.Errorf("CheckCertificateSignature(%s with a changed signature) = nil", p.child.cert.Subject.CommonName)
		}
	}
	if _, err := pki.IssueCertificate(t.Context(), rand.Reader, rootTemplate(), root.cert, leaf.cert.RawSubjectPublicKeyInfo, leaf.key, pki.RSASHA256); err == nil {
		t.Error("IssueCertificate with the key of another issuer succeeded")
	}
}

// The subject key identifiers were compared with hashes computed here.
func TestIssueCertificateDefaults(t *testing.T) {
	gost := newParty(t, nil, "g", pki.DSTU4145GOST34311, nil).cert
	kup := newParty(t, nil, "k", pki.DSTU4145Kupyna512, nil).cert
	ec := newParty(t, nil, "e", pki.ECDSASHA512, nil).cert
	bits := func(c *x509.Certificate) []byte {
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
			t.Fatal(err)
		}
		return spki.Key.Bytes
	}
	g, k, e := gost34311.Sum(bits(gost)), kupyna.Sum256(bits(kup)), sha256.Sum256(bits(ec))
	for _, tt := range []struct {
		cert     *x509.Certificate
		ski      []byte
		policies int
	}{{gost, g[:], 1}, {kup, k[:], 1}, {ec, e[:20], 0}} {
		if !bytes.Equal(tt.cert.SubjectKeyId, tt.ski) || !bytes.Equal(tt.cert.AuthorityKeyId, tt.ski) || len(tt.cert.Policies) != tt.policies {
			t.Errorf("%s: SKI %x, AKI %x, %d policies, want %x and %d", tt.cert.Subject, tt.cert.SubjectKeyId, tt.cert.AuthorityKeyId, len(tt.cert.Policies), tt.ski, tt.policies)
		}
	}
}

// The time-stamp of an ECDSA signer hashes its signature with SHA-2.
func TestClassicSignerTimeStamp(t *testing.T) {
	root := newParty(t, nil, "root", pki.DSTU4145GOST34311, nil)
	leaf := newParty(t, &root, "leaf", pki.ECDSASHA384, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature })
	bes := createSignedData(t, []byte("x"), pki.SignedDataOptions{}, leaf.signer())
	f, tsa := newFakeTSA(t, "")
	cadesT, err := pki.AddSignatureTimeStamp(t.Context(), bes, tsa)
	if err != nil {
		t.Fatalf("AddSignatureTimeStamp(ECDSA signer) error = %v", err)
	}
	if !f.imprintAlg.Equal(pki.ECDSASHA384.DigestAlgorithm()) {
		t.Errorf("the time-stamp is over %v, want the digest of the signer, SHA-384", f.imprintAlg)
	}
	if _, signers, err := pki.VerifySignedData(cadesT, nil, nil); err != nil || signers[0].TimeStamp == nil {
		t.Errorf("VerifySignedData(CAdES-T of an ECDSA signer) = %+v, %v", signers, err)
	}
}

// A root is renewed with its parsed certificate as the template.
func TestIssueCertificateRenewsParsedRoot(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	for range 2 {
		der, err := pki.IssueCertificate(t.Context(), rand.Reader, template, template, spki, key, pki.ECDSASHA256)
		if err != nil {
			t.Fatalf("IssueCertificate() error = %v", err)
		}
		if template, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		if err := pki.CheckCertificateSignature(template, template); err != nil {
			t.Errorf("CheckCertificateSignature() error = %v", err)
		}
	}
}
