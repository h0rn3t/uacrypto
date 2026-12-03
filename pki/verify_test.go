package pki_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

// czoTestSigner verifies czo-test-xlong-full-gost.p7s, the ЦЗО example with
// "full CA data": its signer chain is the test person, «Адміністратор ІТС ЦЗО
// (CA TEST)» and «Центральний засвідчувальний орган (ROOT TEST)», with OCSP
// responses about the first two, and its time-stamp is of 2024-03-04 08:20:41.
func czoTestSigner(t *testing.T) pki.Signer {
	t.Helper()
	der, err := os.ReadFile(filepath.Join("testdata", "czo-test-xlong-full-gost.p7s"))
	if err != nil {
		t.Fatal(err)
	}
	_, signers, err := pki.VerifySignedData(der, nil, nil)
	if err != nil {
		t.Fatalf("VerifySignedData(czo-test-xlong-full-gost.p7s) error = %v", err)
	}
	s := signers[0]
	if len(s.Chain) != 3 || s.TimeStamp == nil || !s.TimeStamp.Time.Equal(time.Date(2024, 3, 4, 8, 20, 41, 0, time.UTC)) {
		t.Fatalf("czo-test-xlong-full-gost.p7s: chain of %d, time-stamp %v, want 3 certificates and 2024-03-04 08:20:41", len(s.Chain), s.TimeStamp)
	}
	return s
}

func subjects(path []*x509.Certificate) []string {
	var names []string
	for _, c := range path {
		names = append(names, c.Subject.CommonName)
	}
	return names
}

func TestVerifyCertificate(t *testing.T) {
	s := czoTestSigner(t)
	leaf, ca, root := s.Chain[0], s.Chain[1], s.Chain[2]
	signedAt := s.TimeStamp.Time // the person's certificate is valid 2024-03-03 22:00 – 2026-03-03 21:59:59
	signing := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	tsa := readCert(t, "czo-test-tsa.der") // TSP server of the test CA, issued by ROOT TEST

	selfSigned, _ := newTestRoot(t)
	plainRoot := issueTestSigner(t, nil, "корінь без basicConstraints", "")
	plainMid := issueTestSigner(t, plainRoot, "проміжний без basicConstraints", "")
	plainLeaf := issueTestSigner(t, plainMid, "кінцевий", "")

	tests := []struct {
		name      string
		cert      *x509.Certificate
		opts      pki.VerifyOptions
		wantPath  []*x509.Certificate
		wantError error
	}{
		{
			name:     "to the root",
			cert:     leaf,
			opts:     pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{ca}, Time: signedAt, KeyUsage: signing},
			wantPath: []*x509.Certificate{leaf, ca, root},
		},
		{
			name:     "through a CA among the roots",
			cert:     leaf,
			opts:     pki.VerifyOptions{Roots: []*x509.Certificate{ca, root}, Time: signedAt},
			wantPath: []*x509.Certificate{leaf, ca, root},
		},
		{
			// IIT refuses this store: 0x33 "certificate not found"
			name:      "a CA without its root",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{ca}, Time: signedAt},
			wantError: pki.ErrUntrusted,
		},
		{
			name:     "a root is a path of one",
			cert:     root,
			opts:     pki.VerifyOptions{Roots: []*x509.Certificate{root}, Time: signedAt},
			wantPath: []*x509.Certificate{root},
		},
		{
			name:     "TSA certificate at the time-stamp",
			cert:     tsa,
			opts:     pki.VerifyOptions{Roots: []*x509.Certificate{root}, Time: signedAt, KeyUsage: x509.KeyUsageDigitalSignature},
			wantPath: []*x509.Certificate{tsa, root},
		},
		{
			name:      "expired now",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{ca}},
			wantError: pki.ErrExpired,
		},
		{
			name:      "before its validity",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{ca}, Time: time.Date(2024, 3, 3, 21, 59, 59, 0, time.UTC)},
			wantError: pki.ErrExpired,
		},
		{
			name:      "no roots",
			cert:      leaf,
			opts:      pki.VerifyOptions{Intermediates: []*x509.Certificate{ca, root}, Time: signedAt},
			wantError: pki.ErrUntrusted,
		},
		{
			name:      "another root",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{readCert(t, "nbu-root-kupyna.der")}, Intermediates: []*x509.Certificate{ca, root}, Time: signedAt},
			wantError: pki.ErrUntrusted,
		},
		{
			name:      "intermediate missing",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{root}, Time: signedAt},
			wantError: pki.ErrUntrusted,
		},
		{
			name:      "self-signed but not a root",
			cert:      selfSigned,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{root}},
			wantError: pki.ErrUntrusted,
		},
		{
			name:      "key usage not allowed",
			cert:      leaf,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{ca}, Time: signedAt, KeyUsage: x509.KeyUsageKeyAgreement},
			wantError: pki.ErrUntrusted,
		},
		{
			name:      "issuer is not a CA",
			cert:      plainLeaf.cert,
			opts:      pki.VerifyOptions{Roots: []*x509.Certificate{plainRoot.cert}, Intermediates: []*x509.Certificate{plainMid.cert}},
			wantError: pki.ErrUntrusted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, err := pki.VerifyCertificate(tt.cert, tt.opts)
			if !errors.Is(err, tt.wantError) {
				t.Fatalf("VerifyCertificate(%s) error = %v, want %v", tt.cert.Subject.CommonName, err, tt.wantError)
			}
			if !slices.EqualFunc(path, tt.wantPath, (*x509.Certificate).Equal) {
				t.Errorf("VerifyCertificate(%s) = %q, want %q", tt.cert.Subject.CommonName, subjects(path), subjects(tt.wantPath))
			}
		})
	}
}

// issue makes a certificate from template under parent with key parentKey;
// a nil parent makes it self-signed.
func issue(t *testing.T, template, parent *x509.Certificate, parentKey *dstu4145.PrivateKey) (*x509.Certificate, *dstu4145.PrivateKey) {
	t.Helper()
	key := newKey(t)
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := pki.CreateCertificate(rand.Reader, template, parent, marshalKey(t, key), parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate(%s) error = %v", template.Subject.CommonName, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func TestVerifyCertificateCAConstraints(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	template := func(serial int64, name string, ca bool, usage x509.KeyUsage) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: usage, MaxPathLen: -1,
		}
	}
	signing := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	rootTmpl := template(1, "корінь", true, x509.KeyUsageCertSign)
	root, rootKey := issue(t, rootTmpl, nil, nil)
	zeroTmpl := template(2, "корінь без проміжних", true, x509.KeyUsageCertSign)
	zeroTmpl.MaxPathLen, zeroTmpl.MaxPathLenZero = 0, true
	rootZero, rootZeroKey := issue(t, zeroTmpl, nil, nil)

	mid, midKey := issue(t, template(3, "ЦСК", true, x509.KeyUsageCertSign), root, rootKey)
	leaf, _ := issue(t, template(4, "підписувач", false, signing), mid, midKey)
	noCertSign, noCertSignKey := issue(t, template(5, "ЦСК без keyCertSign", true, x509.KeyUsageCRLSign), root, rootKey)
	leafOfNoCertSign, _ := issue(t, template(6, "підписувач ЦСК без keyCertSign", false, signing), noCertSign, noCertSignKey)
	midOfZero, midOfZeroKey := issue(t, template(7, "ЦСК під коренем без проміжних", true, x509.KeyUsageCertSign), rootZero, rootZeroKey)
	leafOfZero, _ := issue(t, template(8, "підписувач під коренем без проміжних", false, signing), midOfZero, midOfZeroKey)

	tests := []struct {
		name      string
		cert      *x509.Certificate
		opts      pki.VerifyOptions
		wantError error
	}{
		{name: "allowed", cert: leaf, opts: pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{mid}, KeyUsage: signing}},
		{name: "issuer without keyCertSign", cert: leafOfNoCertSign, opts: pki.VerifyOptions{Roots: []*x509.Certificate{root}, Intermediates: []*x509.Certificate{noCertSign}}, wantError: pki.ErrUntrusted},
		{name: "root allows no intermediate", cert: leafOfZero, opts: pki.VerifyOptions{Roots: []*x509.Certificate{rootZero}, Intermediates: []*x509.Certificate{midOfZero}}, wantError: pki.ErrUntrusted},
		{name: "path length within the limit", cert: midOfZero, opts: pki.VerifyOptions{Roots: []*x509.Certificate{rootZero}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := pki.VerifyCertificate(tt.cert, tt.opts); !errors.Is(err, tt.wantError) {
				t.Errorf("VerifyCertificate(%s) error = %v, want %v", tt.cert.Subject.CommonName, err, tt.wantError)
			}
		})
	}
}

func TestCheckRevocationEmbedded(t *testing.T) {
	s := czoTestSigner(t)
	signedAt := s.TimeStamp.Time // the responses were produced at 08:20:41 and 08:20:42

	tests := []struct {
		name      string
		opts      pki.RevocationOptions
		wantError error
	}{
		{name: "good at the time-stamp", opts: pki.RevocationOptions{Time: signedAt, Responses: s.OCSP}},
		{name: "known within MaxAge", opts: pki.RevocationOptions{Time: signedAt.Add(30 * time.Minute), Responses: s.OCSP}},
		{name: "known too long before", opts: pki.RevocationOptions{Time: signedAt.Add(31 * time.Minute), Responses: s.OCSP}, wantError: pki.ErrRevocationUnavailable},
		{name: "longer MaxAge", opts: pki.RevocationOptions{Time: signedAt.Add(2 * time.Hour), MaxAge: 3 * time.Hour, Responses: s.OCSP}},
		{name: "no responses and no OCSP client", opts: pki.RevocationOptions{Time: signedAt}, wantError: pki.ErrRevocationUnavailable},
		// as in IIT, an X Long without "full CA data" is enough: the CAs are not asked about
		{name: "only the signer's response", opts: pki.RevocationOptions{Time: signedAt, Responses: s.OCSP[:1]}},
		{name: "only the CA's response", opts: pki.RevocationOptions{Time: signedAt, Responses: []*pki.OCSPResponse{nil, s.OCSP[1]}}, wantError: pki.ErrRevocationUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := pki.CheckRevocation(t.Context(), s.Chain, tt.opts); !errors.Is(err, tt.wantError) {
				t.Errorf("CheckRevocation(ЦЗО test chain, %+v) error = %v, want %v", tt.opts, err, tt.wantError)
			}
		})
	}

	// a self-signed root alone has no status to check
	if err := pki.CheckRevocation(t.Context(), s.Chain[2:], pki.RevocationOptions{Time: signedAt}); err != nil {
		t.Errorf("CheckRevocation(ROOT TEST) error = %v, want nil", err)
	}
}

func TestCheckRevocationRevokedByCZO(t *testing.T) {
	// ocsp-czo-revoked.der: revoked 2021-10-07 15:56:54 UTC, superseded
	der, err := os.ReadFile(filepath.Join("testdata", "ocsp-czo-revoked.der"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := readCert(t, "czo-2020.der")
	sn := serial(t, "05E19E2CD92EA299020000000100000006010000")
	resp, err := pki.ParseOCSPResponse(der, sn, issuer)
	if err != nil {
		t.Fatalf("ParseOCSPResponse(ocsp-czo-revoked.der) error = %v", err)
	}
	chain := []*x509.Certificate{{SerialNumber: sn}, issuer}
	revokedAt := time.Date(2021, 10, 7, 15, 56, 54, 0, time.UTC)

	tests := []struct {
		name      string
		at        time.Time
		wantError error
	}{
		{name: "at the response", at: resp.ThisUpdate, wantError: pki.ErrRevoked},
		{name: "at the revocation", at: revokedAt, wantError: pki.ErrRevoked},
		{name: "signed before the revocation", at: revokedAt.Add(-time.Second)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := pki.RevocationOptions{Time: tt.at, MaxAge: 24 * 365 * 10 * time.Hour, Responses: []*pki.OCSPResponse{resp}}
			if err := pki.CheckRevocation(t.Context(), chain, opts); !errors.Is(err, tt.wantError) {
				t.Errorf("CheckRevocation(revoked %v, at %v) error = %v, want %v", revokedAt, tt.at, err, tt.wantError)
			}
		})
	}

	// a response about the certificate checked against another issuer counts for nothing
	other := []*x509.Certificate{{SerialNumber: sn}, readCert(t, "czo-2601.der")}
	opts := pki.RevocationOptions{Time: resp.ThisUpdate, Responses: []*pki.OCSPResponse{resp}}
	if err := pki.CheckRevocation(t.Context(), other, opts); !errors.Is(err, pki.ErrRevocationUnavailable) {
		t.Errorf("CheckRevocation(response of another issuer) error = %v, want ErrRevocationUnavailable", err)
	}
}

func TestCheckRevocationOnline(t *testing.T) {
	ca, caKey := newTestRoot(t)
	revokedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	o := &ocspResponder{ca: ca, responder: ca, key: caKey, good: big.NewInt(10), revoked: big.NewInt(11), revokedAt: revokedAt}
	srv := httptest.NewTestServer(t, o)
	client := &pki.OCSPClient{URL: "http://ocsp.example/", HTTPClient: srv.Client()}
	down := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	unreachable := &pki.OCSPClient{URL: "http://ocsp.example/", HTTPClient: down.Client()}

	tests := []struct {
		name      string
		serial    int64
		at        time.Time
		client    *pki.OCSPClient
		wantError error
	}{
		{name: "good", serial: 10, client: client},
		{name: "revoked", serial: 11, client: client, wantError: pki.ErrRevoked},
		{name: "revoked after signing", serial: 11, at: revokedAt.Add(-time.Minute), client: client},
		{name: "unknown to the CA", serial: 12, client: client, wantError: pki.ErrUntrusted},
		{name: "responder down", serial: 10, client: unreachable, wantError: pki.ErrRevocationUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain := []*x509.Certificate{{SerialNumber: big.NewInt(tt.serial)}, ca}
			if err := pki.CheckRevocation(t.Context(), chain, pki.RevocationOptions{Time: tt.at, OCSP: tt.client}); !errors.Is(err, tt.wantError) {
				t.Errorf("CheckRevocation(serial %d, at %v) error = %v, want %v", tt.serial, tt.at, err, tt.wantError)
			}
		})
	}

	// a response at hand about another certificate does not stop the online check
	s := czoTestSigner(t)
	chain := []*x509.Certificate{{SerialNumber: big.NewInt(11)}, ca}
	if err := pki.CheckRevocation(t.Context(), chain, pki.RevocationOptions{Responses: s.OCSP, OCSP: client}); !errors.Is(err, pki.ErrRevoked) {
		t.Errorf("CheckRevocation(other responses, then online) error = %v, want ErrRevoked", err)
	}
	if err := pki.CheckRevocation(t.Context(), nil, pki.RevocationOptions{OCSP: client}); err == nil {
		t.Error("CheckRevocation(empty chain) error = nil, want error")
	}
}

func TestVerifySignedDataErrors(t *testing.T) {
	signer := newTestSigner(t)
	content := []byte("Підписаний документ.")
	bundle, err := pki.MarshalCertificateBundle([]*x509.Certificate{signer.cert})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := os.ReadFile(filepath.Join("testdata", "jkurwa-enc-message.p7"))
	if err != nil {
		t.Fatal(err)
	}
	signed := signer.signedData(t, content, cmsOptions{})
	chunked, err := os.ReadFile(filepath.Join("testdata", "czo-test-xlong-full-gost-ber.p7s"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := slices.Clone(signed)
	tampered[len(tampered)-1] ^= 1

	tests := []struct {
		name      string
		der       []byte
		certs     []*x509.Certificate
		wantError error
	}{
		{name: "empty", der: nil, wantError: pki.ErrMalformed},
		{name: "garbage", der: []byte("not a signature"), wantError: pki.ErrMalformed},
		{name: "truncated", der: signed[:len(signed)/2], wantError: pki.ErrMalformed},
		{name: "EnvelopedData", der: envelope, wantError: pki.ErrMalformed},
		{name: "no signers", der: bundle, wantError: pki.ErrMalformed},
		{name: "signer certificate left out", der: signer.signedData(t, content, cmsOptions{omitCert: true}), wantError: pki.ErrCertificateNotFound},
		{name: "signer certificate passed in", der: signer.signedData(t, content, cmsOptions{omitCert: true}), certs: []*x509.Certificate{signer.cert}},
		{name: "changed signature", der: tampered, wantError: pki.ErrInvalidSignature},
		// IIT 0x21: the BER forms it does not read (see TestCheckIITForms)
		{name: "BER ContentInfo", der: toBER(t, signed)},
		{name: "BER with the content in chunks", der: chunked, wantError: pki.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := pki.VerifySignedData(tt.der, nil, tt.certs); !errors.Is(err, tt.wantError) {
				t.Errorf("VerifySignedData(%s) error = %v, want %v", tt.name, err, tt.wantError)
			}
		})
	}

	// a time-stamp whose TSA certificate is missing is not the signer's certificate missing
	der, err := os.ReadFile(filepath.Join("testdata", "czo-test-t-kupyna.p7s"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pki.VerifySignedData(der, nil, nil); err == nil || errors.Is(err, pki.ErrCertificateNotFound) {
		t.Errorf("VerifySignedData(CAdES-T without the TSA certificate) error = %v, want an error other than ErrCertificateNotFound", err)
	}
}
