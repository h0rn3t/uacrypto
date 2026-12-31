package hsm_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/hsm"
	"github.com/h0rn3t/uacrypto/pki"
)

const (
	testPIN   = "test-pin-7391"
	testSOPIN = "test-so-pin-2846"
)

// softHSM starts SoftHSM (SOFTHSM_LIB names its library) with a new token in a
// temporary directory and returns a session that is logged in.
func softHSM(t *testing.T) (*pkcs11.Ctx, pkcs11.SessionHandle) {
	t.Helper()
	lib := os.Getenv("SOFTHSM_LIB")
	if lib == "" {
		t.Skip("SOFTHSM_LIB is not set: run make -C parity hsm")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	module := pkcs11.New(lib)
	if module == nil {
		t.Fatalf("cannot load %s", lib)
	}
	check(t, module.Initialize())
	t.Cleanup(func() {
		_ = module.Finalize() // the test may have closed the session itself
		module.Destroy()
	})
	slots, err := module.GetSlotList(true)
	check(t, err)
	check(t, module.InitToken(slots[0], testSOPIN, "uacrypto"))
	slots, err = module.GetSlotList(true) // the token moves to a slot of its own
	check(t, err)
	session, err := module.OpenSession(slots[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	check(t, err)
	check(t, module.Login(session, pkcs11.CKU_SO, testSOPIN))
	check(t, module.InitPIN(session, testPIN))
	check(t, module.Logout(session))
	check(t, module.Login(session, pkcs11.CKU_USER, testPIN))
	return module, session
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func attr(kind uint, value any) *pkcs11.Attribute { return pkcs11.NewAttribute(kind, value) }

// generate makes a key pair under id whose private key is sensitive and
// cannot be extracted.
func generate(t *testing.T, module *pkcs11.Ctx, session pkcs11.SessionHandle, id byte, mechanism uint, sign bool, public ...*pkcs11.Attribute) pkcs11.ObjectHandle {
	t.Helper()
	_, private, err := module.GenerateKeyPair(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)},
		append(public, attr(pkcs11.CKA_TOKEN, true), attr(pkcs11.CKA_VERIFY, true), attr(pkcs11.CKA_ID, []byte{id})),
		[]*pkcs11.Attribute{attr(pkcs11.CKA_TOKEN, true), attr(pkcs11.CKA_PRIVATE, true), attr(pkcs11.CKA_SENSITIVE, true), attr(pkcs11.CKA_EXTRACTABLE, false),
			attr(pkcs11.CKA_SIGN, sign), attr(pkcs11.CKA_ID, []byte{id})})
	check(t, err)
	return private
}

func ecParams(t *testing.T, oid asn1.ObjectIdentifier) *pkcs11.Attribute {
	t.Helper()
	der, err := asn1.Marshal(oid)
	check(t, err)
	return attr(pkcs11.CKA_EC_PARAMS, der)
}

var (
	p256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	p384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	p521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

func spkiOf(t *testing.T, public crypto.PublicKey) []byte {
	t.Helper()
	if k, ok := public.(*dstu4145.PublicKey); ok {
		der, err := pki.MarshalPublicKey(&pki.PublicKey{Key: k, DKE: dstu9311.DKE1()})
		check(t, err)
		return der
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	check(t, err)
	return der
}

// ocspServer answers every signed request of ca that names one certificate as
// good, signing with the key of the device too.
type ocspServer struct {
	ca      *x509.Certificate
	signer  crypto.Signer
	profile pki.SignatureProfile
}

func (o *ocspServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := pki.ParseOCSPRequest(body)
	if err == nil {
		_, err = req.Authenticate([]*x509.Certificate{o.ca})
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	now := time.Now()
	resp, err := pki.IssueOCSPResponse(r.Context(), rand.Reader, &pki.OCSPResponseTemplate{ProducedAt: now, Nonce: req.Nonce,
		Responses: []pki.OCSPSingleResponse{{CertID: req.CertIDs[0], ThisUpdate: now}}}, o.ca, o.signer, o.profile)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(resp) // the client reads what arrives
}

// useKey issues a CA certificate for the key of signer and has the key sign a
// CMS, a certificate, a CRL, and an OCSP request and response.
func useKey(t *testing.T, signer *pki.ProviderSigner, profile pki.SignatureProfile) *x509.Certificate {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	spki := spkiOf(t, signer.Public())
	issue := func(tmpl, parent *x509.Certificate) *x509.Certificate {
		t.Helper()
		der, err := pki.IssueCertificate(t.Context(), rand.Reader, tmpl, parent, spki, signer, profile)
		if err != nil {
			t.Fatalf("IssueCertificate(%v) error = %v", profile, err)
		}
		cert, err := x509.ParseCertificate(der)
		check(t, err)
		return cert
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "HSM CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	ca := issue(tmpl, tmpl)
	leaf := issue(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}, ca)
	if _, err := pki.VerifyCertificate(leaf, pki.VerifyOptions{Roots: []*x509.Certificate{ca}}); err != nil {
		t.Errorf("VerifyCertificate(%v) error = %v", profile, err)
	}

	cms, err := pki.CreateSignedData(t.Context(), rand.Reader, strings.NewReader("договір"), []pki.CMSSigner{{Certificate: ca, Key: signer, Profile: profile}}, pki.SignedDataOptions{})
	if err != nil {
		t.Fatalf("CreateSignedData(%v) error = %v", profile, err)
	}
	if _, _, err := pki.VerifySignedData(cms, nil, nil); err != nil {
		t.Errorf("VerifySignedData(%v) error = %v", profile, err)
	}
	crl, err := pki.IssueRevocationList(t.Context(), rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, ca, signer, profile)
	if err != nil {
		t.Fatalf("IssueRevocationList(%v) error = %v", profile, err)
	}
	if _, err := pki.ParseRevocationList(crl, ca); err != nil {
		t.Errorf("ParseRevocationList(%v) error = %v", profile, err)
	}
	client := &pki.OCSPClient{URL: "http://ocsp.example/", HTTPClient: httptest.NewTestServer(t, &ocspServer{ca, signer, profile}).Client(),
		Signer: &pki.OCSPRequestSigner{Certificate: ca, Key: signer, Profile: profile}}
	if _, err := client.Check(t.Context(), leaf, ca); err != nil {
		t.Errorf("Check(%v) error = %v", profile, err)
	}
	return ca
}

func TestSoftHSM(t *testing.T) {
	module, session := softHSM(t)
	provider := hsm.New(module, session, hsm.Options{})
	ecdsaProfiles := []pki.SignatureProfile{pki.ECDSASHA256, pki.ECDSASHA384, pki.ECDSASHA512}
	rsaProfiles := []pki.SignatureProfile{pki.RSASHA256, pki.RSASHA384, pki.RSASHA512, pki.RSAPSSSHA256, pki.RSAPSSSHA384, pki.RSAPSSSHA512}
	keys := []struct {
		name     string
		private  pkcs11.ObjectHandle
		secret   uint // the attribute with the private value
		profiles []pki.SignatureProfile
	}{
		{"P-256", generate(t, module, session, 1, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p256)), pkcs11.CKA_VALUE, ecdsaProfiles},
		{"P-384", generate(t, module, session, 2, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p384)), pkcs11.CKA_VALUE, ecdsaProfiles},
		{"P-521", generate(t, module, session, 3, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p521)), pkcs11.CKA_VALUE, ecdsaProfiles},
		{"RSA", generate(t, module, session, 4, pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, true, attr(pkcs11.CKA_MODULUS_BITS, 2048), attr(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1})), pkcs11.CKA_PRIVATE_EXPONENT, rsaProfiles},
	}
	for i, key := range keys {
		if values, err := module.GetAttributeValue(session, key.private, []*pkcs11.Attribute{attr(key.secret, nil)}); !errors.Is(err, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_SENSITIVE)) {
			t.Errorf("%s: the token gives the private key out: %d values, %v", key.name, len(values), err)
		}
		keyID := hsm.KeyID([]byte{byte(i + 1)})
		described, err := provider.DescribeKey(t.Context(), keyID)
		if err != nil || !slices.Equal(described.Profiles, key.profiles) {
			t.Fatalf("DescribeKey(%s) = %v, %v, want %v", key.name, described.Profiles, err, key.profiles)
		}
		signer, err := pki.NewProviderSigner(t.Context(), provider, keyID)
		check(t, err)
		for _, profile := range key.profiles {
			useKey(t, signer, profile)
		}
	}
}

func TestSoftHSMFailures(t *testing.T) {
	module, session := softHSM(t)
	provider := hsm.New(module, session, hsm.Options{})
	generate(t, module, session, 1, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p256))
	generate(t, module, session, 2, pkcs11.CKM_EC_KEY_PAIR_GEN, false, ecParams(t, p256))
	generate(t, module, session, 3, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p256))
	generate(t, module, session, 3, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p256))
	signer, err := pki.NewProviderSigner(t.Context(), provider, hsm.KeyID([]byte{1}))
	check(t, err)
	ca := useKey(t, signer, pki.ECDSASHA256)
	sign := func(ctx context.Context, s crypto.Signer, profile pki.SignatureProfile) error {
		der, err := pki.CreateSignedData(ctx, rand.Reader, strings.NewReader("x"), []pki.CMSSigner{{Certificate: ca, Key: s, Profile: profile}}, pki.SignedDataOptions{})
		if err == nil || der != nil {
			t.Errorf("CreateSignedData = %d bytes, %v, want an error", len(der), err)
		} else if strings.Contains(err.Error(), testPIN) {
			t.Errorf("the error holds the PIN: %v", err)
		}
		return err
	}

	for name, id := range map[string]string{"no such key": hsm.KeyID([]byte{9}), "two keys": hsm.KeyID([]byte{3}), "not hex": "ключ", "empty": ""} {
		if _, err := pki.NewProviderSigner(t.Context(), provider, id); !errors.Is(err, hsm.ErrKeyNotFound) {
			t.Errorf("NewProviderSigner(%s) error = %v, want ErrKeyNotFound", name, err)
		}
	}
	// CKA_SIGN is off
	if key, err := provider.DescribeKey(t.Context(), hsm.KeyID([]byte{2})); err != nil || len(key.Profiles) != 0 {
		t.Errorf("DescribeKey(key that may not sign) = %v, %v, want no profiles", key.Profiles, err)
	}

	// a mechanism the token does not have, asked directly and through the signer
	digest := make([]byte, 32)
	for _, profile := range []pki.SignatureProfile{pki.DSTU4145Kupyna256, pki.RSASHA256, pki.RSAPSSSHA256, 0} {
		if _, err := provider.SignDigest(t.Context(), hsm.KeyID([]byte{1}), profile, digest); !errors.Is(err, pki.ErrUnsupportedProfile) {
			t.Errorf("SignDigest(%v) with an EC key error = %v, want ErrUnsupportedProfile", profile, err)
		}
	}
	missing := hsm.New(module, session, hsm.Options{DSTU4145Mechanism: 0x80420031, DSTU4145KeyType: pkcs11.CKK_EC})
	if _, err := missing.SignDigest(t.Context(), hsm.KeyID([]byte{1}), pki.DSTU4145Kupyna256, digest); !errors.Is(err, pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID)) {
		t.Errorf("SignDigest(mechanism SoftHSM lacks) error = %v, want CKR_MECHANISM_INVALID", err)
	}
	if key, err := missing.DescribeKey(t.Context(), hsm.KeyID([]byte{1})); err != nil || slices.Contains(key.Profiles, pki.DSTU4145Kupyna256) {
		t.Errorf("DescribeKey = %v, %v: a mechanism that SoftHSM lacks is advertised", key.Profiles, err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sign(cancelled, signer, pki.ECDSASHA256); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v, want context.Canceled", err)
	}
	// the session still works after the failures, and not after it ends
	if _, err := pki.CreateSignedData(t.Context(), rand.Reader, strings.NewReader("x"), []pki.CMSSigner{{Certificate: ca, Key: signer, Profile: pki.ECDSASHA256}}, pki.SignedDataOptions{}); err != nil {
		t.Errorf("CreateSignedData after the failures error = %v", err)
	}
	check(t, module.CloseSession(session))
	err = sign(t.Context(), signer, pki.ECDSASHA256)
	if _, ok := errors.AsType[*pki.ProviderError](err); !ok || !errors.Is(err, pkcs11.Error(pkcs11.CKR_SESSION_HANDLE_INVALID)) {
		t.Errorf("closed session: %v, want a ProviderError with CKR_SESSION_HANDLE_INVALID", err)
	}
}

// SoftHSM has no DSTU 4145, so only the refusals are checked here; TestDevice
// opens an envelope on a device.
func TestKeyAgreerFailures(t *testing.T) {
	module, session := softHSM(t)
	generate(t, module, session, 1, pkcs11.CKM_EC_KEY_PAIR_GEN, true, ecParams(t, p256))
	id := hsm.KeyID([]byte{1})
	if _, err := hsm.New(module, session, hsm.Options{}).KeyAgreer(t.Context(), id); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("KeyAgreer(no mechanism) error = %v, want ErrUnsupported", err)
	}
	// the EC key passes for a DSTU 4145 one
	provider := hsm.New(module, session, hsm.Options{DSTU4145KeyType: pkcs11.CKK_EC, DSTU4145DeriveMechanism: pkcs11.CKM_ECDH1_DERIVE})
	if _, err := provider.KeyAgreer(t.Context(), hsm.KeyID([]byte{9})); !errors.Is(err, hsm.ErrKeyNotFound) {
		t.Errorf("KeyAgreer(no such key) error = %v, want ErrKeyNotFound", err)
	}
	if _, err := provider.KeyAgreer(t.Context(), id); err == nil {
		t.Error("KeyAgreer(key without a certificate) error = nil, want an error")
	}

	key, cert := agreementParty(t, "одержувач", dstu4145.M257)
	_, err := module.CreateObject(session, []*pkcs11.Attribute{attr(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE), attr(pkcs11.CKA_CERTIFICATE_TYPE, pkcs11.CKC_X_509),
		attr(pkcs11.CKA_TOKEN, true), attr(pkcs11.CKA_ID, []byte{1}), attr(pkcs11.CKA_SUBJECT, cert.RawSubject), attr(pkcs11.CKA_VALUE, cert.Raw)})
	check(t, err)
	agreer, err := provider.KeyAgreer(t.Context(), id)
	check(t, err)
	if !slices.Equal(agreer.Public().Bytes(), key.Public().Bytes()) {
		t.Error("KeyAgreer.Public() is not the key of the certificate")
	}
	if secret, err := agreer.ECDH(key.Public()); err == nil || secret != nil {
		t.Errorf("ECDH(the token refuses the point) = %d bytes, %v, want an error", len(secret), err)
	}
	other, _ := agreementParty(t, "інша крива", dstu4145.M431)
	if _, err := agreer.ECDH(other.Public()); err == nil {
		t.Error("ECDH(key on another curve) error = nil, want an error")
	}
	if _, err := agreer.ECDHStandard(key.Public()); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ECDHStandard() error = %v, want ErrUnsupported", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := provider.KeyAgreer(cancelled, id); !errors.Is(err, context.Canceled) {
		t.Errorf("KeyAgreer(cancelled) error = %v, want context.Canceled", err)
	}
}

// agreementParty returns a new key in memory with a self-signed key agreement
// certificate.
func agreementParty(t *testing.T, name string, curve int) (*dstu4145.PrivateKey, *x509.Certificate) {
	t.Helper()
	c, err := dstu4145.NamedCurve(curve)
	check(t, err)
	key, err := dstu4145.GenerateKey(c, rand.Reader)
	check(t, err)
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, NotBefore: now, NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageKeyAgreement}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, spkiOf(t, key.Public()), key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	return key, cert
}

// openOnDevice encrypts an envelope from a key in memory to the key agreement
// key id and opens it on the device.
func openOnDevice(t *testing.T, provider *hsm.Provider, module *pkcs11.Ctx, session pkcs11.SessionHandle, id string) {
	t.Helper()
	agreer, err := provider.KeyAgreer(t.Context(), id)
	check(t, err)
	raw, err := hex.DecodeString(id)
	check(t, err)
	check(t, module.FindObjectsInit(session, []*pkcs11.Attribute{attr(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE), attr(pkcs11.CKA_ID, raw)}))
	objects, _, err := module.FindObjects(session, 1)
	check(t, err)
	check(t, module.FindObjectsFinal(session))
	values, err := module.GetAttributeValue(session, objects[0], []*pkcs11.Attribute{attr(pkcs11.CKA_VALUE, nil)})
	check(t, err)
	cert, err := x509.ParseCertificate(values[0].Value)
	check(t, err)
	key, sender := agreementParty(t, "відправник", dstu4145.M257)
	der, err := pki.EncryptEnvelopedData(rand.Reader, []byte("конверт"), key, sender, []*x509.Certificate{cert})
	check(t, err)
	env, err := pki.OpenEnvelopedData(der, agreer, cert, []*x509.Certificate{sender})
	if err != nil || string(env.Content) != "конверт" {
		t.Fatalf("OpenEnvelopedData(on the device) = %+v, %v, want the content", env, err)
	}
	t.Log("envelope: ok")
}

// TestDevice signs with an existing key of a real device, see README.md, and
// opens an envelope when HSM_AGREEMENT_KEY_ID names a key agreement key. It
// stores nothing on the device: a shared secret is an object of the session.
func TestDevice(t *testing.T) {
	lib, id := os.Getenv("HSM_LIB"), os.Getenv("HSM_KEY_ID")
	if lib == "" || id == "" {
		t.Skip("HSM_LIB and HSM_KEY_ID are not set: no device to check")
	}
	number := func(name string) uint {
		s := os.Getenv(name)
		if s == "" {
			return 0
		}
		n, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return uint(n)
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Fatalf("HSM_KEY_ID: %v", err)
	}
	module := pkcs11.New(lib)
	if module == nil {
		t.Fatalf("cannot load %s", lib)
	}
	defer module.Destroy()
	check(t, module.Initialize())
	defer func() { _ = module.Finalize() }() // the process ends
	slot := number("HSM_SLOT")
	token, err := module.GetTokenInfo(slot)
	check(t, err)
	t.Logf("device: %s %s, firmware %d.%d", token.ManufacturerID, token.Model, token.FirmwareVersion.Major, token.FirmwareVersion.Minor)
	session, err := module.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
	check(t, err)
	defer func() { _ = module.CloseSession(session) }() // the process ends
	check(t, module.Login(session, pkcs11.CKU_USER, os.Getenv("HSM_PIN")))
	provider := hsm.New(module, session, hsm.Options{DSTU4145Mechanism: number("HSM_DSTU_MECHANISM"), DSTU4145KeyType: number("HSM_DSTU_KEY_TYPE"),
		DSTU4145DeriveMechanism: number("HSM_DSTU_DERIVE_MECHANISM")})
	if agreement := os.Getenv("HSM_AGREEMENT_KEY_ID"); agreement != "" {
		openOnDevice(t, provider, module, session, agreement)
	}
	key, err := provider.DescribeKey(t.Context(), id)
	check(t, err)
	if len(key.Profiles) == 0 {
		t.Fatal("the key signs with no profile")
	}
	signer, err := pki.NewProviderSigner(t.Context(), provider, id)
	check(t, err)
	for _, profile := range key.Profiles {
		useKey(t, signer, profile)
		t.Logf("%v: ok", profile)
	}
}
