package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h0rn3t/uacrypto/pki"
)

const remotePIN = "PIN-4815162342"

// remoteService is a signing service over HTTP: it holds the keys, the client
// side remoteKeys is a KeyProvider with a reference to them.
type remoteService struct {
	keys     map[string]party
	profiles map[string][]pki.SignatureProfile
	mode     string
	started  chan struct{} // of a request in the mode "hang"
	signed   int
}

type signRequest struct {
	Key     string
	Profile pki.SignatureProfile
	Digest  []byte
}

func (s *remoteService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.signed++
	switch s.mode {
	case "hang":
		close(s.started)
		<-r.Context().Done()
		return
	case "expired":
		http.Error(w, "session of "+r.Header.Get("Authorization")+" expired", http.StatusUnauthorized)
		return
	}
	opts := crypto.SignerOpts(pki.DSTUSignerOpts{Profile: req.Profile})
	switch req.Profile {
	case pki.ECDSASHA256:
		opts = crypto.SHA256
	case pki.RSAPSSSHA256:
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	default: // DSTU 4145, the options above
	}
	sig, err := s.keys[req.Key].key.Sign(rand.Reader, req.Digest, opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.mode == "malformed" {
		sig = sig[:len(sig)-1]
	}
	_, _ = w.Write(sig) // the client reads what arrives
}

type remoteKeys struct {
	service *remoteService
	client  *http.Client
}

func (r *remoteKeys) DescribeKey(ctx context.Context, keyID string) (pki.ProviderKey, error) {
	if err := ctx.Err(); err != nil {
		return pki.ProviderKey{}, err
	}
	p, ok := r.service.keys[keyID]
	if !ok {
		return pki.ProviderKey{}, fmt.Errorf("no key %s for %s", keyID, remotePIN)
	}
	return pki.ProviderKey{Public: p.key.Public(), Profiles: r.service.profiles[keyID]}, nil
}

func (r *remoteKeys) SignDigest(ctx context.Context, keyID string, profile pki.SignatureProfile, digest []byte) ([]byte, error) {
	body, err := json.Marshal(signRequest{keyID, profile, digest})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://signer.example/sign?pin="+remotePIN, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", remotePIN)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err // names the address with the PIN
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, answer)
	}
	return answer, nil
}

func newRemote(t *testing.T, profiles ...pki.SignatureProfile) (*remoteService, *remoteKeys) {
	t.Helper()
	s := &remoteService{keys: map[string]party{}, profiles: map[string][]pki.SignatureProfile{}, started: make(chan struct{})}
	for _, p := range profiles {
		s.keys[p.String()], s.profiles[p.String()] = newParty(t, nil, p.String(), p, nil), []pki.SignatureProfile{p}
	}
	return s, &remoteKeys{s, httptest.NewTestServer(t, s).Client()}
}

func TestProviderSigner(t *testing.T) {
	profiles := []pki.SignatureProfile{pki.DSTU4145GOST34311, pki.DSTU4145Kupyna256, pki.ECDSASHA256, pki.RSAPSSSHA256}
	service, keys := newRemote(t, profiles...)
	now := time.Now()
	for _, profile := range profiles {
		signer, err := pki.NewProviderSigner(t.Context(), keys, profile.String())
		if err != nil {
			t.Fatalf("NewProviderSigner(%v) error = %v", profile, err)
		}
		ca := service.keys[profile.String()].cert

		cms, err := pki.CreateSignedData(t.Context(), rand.Reader, strings.NewReader("договір"), []pki.CMSSigner{{Certificate: ca, Key: signer, Profile: profile}}, pki.SignedDataOptions{})
		if err != nil {
			t.Fatalf("CreateSignedData(%v) error = %v", profile, err)
		}
		if _, _, err := pki.VerifySignedData(cms, nil, nil); err != nil {
			t.Errorf("VerifySignedData(%v) error = %v", profile, err)
		}

		_, spki := newPartyKey(t, pki.ECDSASHA256)
		tmpl := rootTemplate()
		tmpl.IsCA, tmpl.MaxPathLenZero, tmpl.KeyUsage = false, false, x509.KeyUsageDigitalSignature
		der, err := pki.IssueCertificate(t.Context(), rand.Reader, tmpl, ca, spki, signer, profile)
		if err != nil {
			t.Fatalf("IssueCertificate(%v) error = %v", profile, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := pki.CheckCertificateSignature(cert, ca); err != nil {
			t.Errorf("CheckCertificateSignature(%v) error = %v", profile, err)
		}

		crl, err := pki.IssueRevocationList(t.Context(), rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, ca, signer, profile)
		if err != nil {
			t.Fatalf("IssueRevocationList(%v) error = %v", profile, err)
		}
		if _, err := pki.ParseRevocationList(crl, ca); err != nil {
			t.Errorf("ParseRevocationList(%v) error = %v", profile, err)
		}

		// the request and the response are both signed by the service
		b := &batchResponder{responder: party{ca, signer, profile}, authorized: []*x509.Certificate{ca}}
		client := newBatchClient(t, b)
		client.Signer = &pki.OCSPRequestSigner{Certificate: ca, Key: signer, Profile: profile}
		if _, err := client.CheckBatch(t.Context(), batchQueries(ca, 10, 11)); err != nil {
			t.Errorf("CheckBatch(%v) error = %v", profile, err)
		}
	}
	if want := 5 * len(profiles); service.signed != want {
		t.Errorf("the service signed %d times, want %d: one for each message", service.signed, want)
	}
}

func TestProviderSignerFailures(t *testing.T) {
	service, keys := newRemote(t, pki.ECDSASHA256, pki.DSTU4145Kupyna256)
	sign := func(ctx context.Context, keyID string, profile pki.SignatureProfile) error {
		t.Helper()
		signer, err := pki.NewProviderSigner(t.Context(), keys, keyID)
		if err != nil {
			t.Fatal(err)
		}
		der, err := pki.CreateSignedData(ctx, rand.Reader, strings.NewReader("x"), []pki.CMSSigner{{Certificate: service.keys[keyID].cert, Key: signer, Profile: profile}}, pki.SignedDataOptions{})
		if err == nil || der != nil {
			t.Errorf("CreateSignedData = %d bytes, %v, want an error", len(der), err)
			return errors.New("no error")
		}
		if strings.Contains(err.Error(), remotePIN) {
			t.Errorf("the error gives the PIN away: %v", err)
		}
		return err
	}
	ec, dstu := pki.ECDSASHA256.String(), pki.DSTU4145Kupyna256.String()

	service.mode = "malformed"
	for id, profile := range map[string]pki.SignatureProfile{ec: pki.ECDSASHA256, dstu: pki.DSTU4145Kupyna256} {
		if err := sign(t.Context(), id, profile); !errors.Is(err, pki.ErrInvalidSignature) {
			t.Errorf("%s: malformed signature: %v, want ErrInvalidSignature", id, err)
		}
	}
	service.mode = "expired"
	err := sign(t.Context(), ec, pki.ECDSASHA256)
	if p, ok := errors.AsType[*pki.ProviderError](err); !ok || p.KeyID != ec || p.Op != "sign" || !strings.Contains(p.Unwrap().Error(), "expired") {
		t.Errorf("expired session: %v, want a ProviderError that wraps the answer", err)
	}
	if service.signed != 3 {
		t.Errorf("%d calls for 3 failures: a call was tried again", service.signed)
	}

	// an advertised profile only: no other key or algorithm instead, and no call
	calls := service.signed
	if err := sign(t.Context(), dstu, pki.DSTU4145GOST34311); !errors.Is(err, pki.ErrUnsupportedProfile) {
		t.Errorf("unsupported profile: %v, want ErrUnsupportedProfile", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sign(cancelled, ec, pki.ECDSASHA256); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before: %v, want context.Canceled", err)
	}
	if service.signed != calls {
		t.Errorf("the service was called %d times for requests it must not see", service.signed-calls)
	}

	// a cancellation reaches a call that is already running
	service.mode = "hang"
	running, stop := context.WithCancel(t.Context())
	go func() {
		<-service.started
		stop()
	}()
	if err := sign(running, ec, pki.ECDSASHA256); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while signing: %v, want context.Canceled", err)
	}

	_, err = pki.NewProviderSigner(t.Context(), keys, "немає")
	if _, ok := errors.AsType[*pki.ProviderError](err); !ok || strings.Contains(err.Error(), remotePIN) {
		t.Errorf("NewProviderSigner(unknown key) error = %v, want a ProviderError without the PIN", err)
	}
}

func TestProviderSignerOptions(t *testing.T) {
	_, keys := newRemote(t, pki.RSAPSSSHA256, pki.ECDSASHA256, pki.DSTU4145Kupyna256)
	digest := make([]byte, 32)
	for name, tt := range map[string]struct {
		key  pki.SignatureProfile
		opts crypto.SignerOpts
		size int
	}{
		"PKCS #1 with a PSS key":  {pki.RSAPSSSHA256, crypto.SHA256, 32},
		"another salt length":     {pki.RSAPSSSHA256, &rsa.PSSOptions{SaltLength: 20, Hash: crypto.SHA256}, 32},
		"SHA-1":                   {pki.ECDSASHA256, crypto.SHA1, 20},
		"no options":              {pki.ECDSASHA256, nil, 32},
		"DSTU options, ECDSA key": {pki.ECDSASHA256, pki.DSTUSignerOpts{Profile: pki.DSTU4145Kupyna256}, 32},
		"ECDSA options, DSTU key": {pki.DSTU4145Kupyna256, crypto.SHA256, 32},
		"ECDSA profile, DSTU key": {pki.DSTU4145Kupyna256, pki.DSTUSignerOpts{Profile: pki.ECDSASHA256}, 32},
	} {
		signer, err := pki.NewProviderSigner(t.Context(), keys, tt.key.String())
		if err != nil {
			t.Fatal(err)
		}
		if sig, err := signer.Sign(rand.Reader, digest[:tt.size], tt.opts); !errors.Is(err, pki.ErrUnsupportedProfile) {
			t.Errorf("Sign(%s) = %x, %v, want ErrUnsupportedProfile", name, sig, err)
		}
	}
	signer, err := pki.NewProviderSigner(t.Context(), keys, pki.ECDSASHA256.String())
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := signer.Sign(rand.Reader, digest[:31], crypto.SHA256); err == nil {
		t.Errorf("Sign(31-byte digest) = %x, want an error", sig)
	}
}
