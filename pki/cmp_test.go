package pki_test

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

// The CMS data that the IIT library posted to a local server for
// iit-123456.pfx (EUGetCertificatesByKeyInfo, 2026-12-31): the words 13, 0, 2,
// the identifiers of both keys, an empty one, and the words 1, 1, 0.
const (
	iitCMPPrefix = "30818706092a864886f70d010701a07a0478" + "0d0000000000000002000000"
	iitCMPSKI1   = "4b269ac55f477b40d8c8b7282b72a48e7aea4c609396532d24f7e89a127f357c"
	iitCMPSKI2   = "46129181c259c5abe7efd2612cfe4e02508ccdde13f3d0c327ced8b8824380ed"
	iitCMPSuffix = "0000000000000000000000000000000000000000000000000000000000000000" + "010000000100000000000000"
)

// cmpServer answers every request with answer and keeps the last one.
func cmpServer(t *testing.T, status int, answer []byte) (client *pki.CMPClient, requests *[][]byte) {
	t.Helper()
	requests = new([][]byte)
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if _, typed := r.Header["Content-Type"]; err != nil || r.Method != http.MethodPost || typed {
			http.Error(w, "want POST without a content type, as IIT sends", http.StatusBadRequest)
			return
		}
		*requests = append(*requests, body)
		w.WriteHeader(status)
		_, _ = w.Write(answer) // the client reads what arrives
	}))
	return &pki.CMPClient{HTTPClient: srv.Client(), URL: srv.URL}, requests
}

// cmpAnswer returns the CMS data of the words header, in hex, and rest.
func cmpAnswer(t *testing.T, header string, rest []byte) []byte {
	t.Helper()
	return mustMarshal(t, struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, append(mustHex(t, header), rest...)})
}

func publicKeyOf(t *testing.T, cert *x509.Certificate) *dstu4145.PublicKey {
	t.Helper()
	pub, err := pki.ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		t.Fatal(err)
	}
	return pub.Key
}

func TestCMPRequest(t *testing.T) {
	pfx, err := pki.DecodePFX(readTestdata(t, "iit-123456.pfx"), "123456")
	if err != nil {
		t.Fatal(err)
	}
	first, second := pfx.Keys[0].Public(), pfx.Keys[1].Public()
	tests := []struct {
		name string
		keys []*dstu4145.PublicKey
		want string
	}{
		{"both keys of a file", []*dstu4145.PublicKey{first, second}, iitCMPPrefix + iitCMPSKI1 + iitCMPSKI2 + iitCMPSuffix},
		{"one key, written twice", []*dstu4145.PublicKey{first}, iitCMPPrefix + iitCMPSKI1 + iitCMPSKI1 + iitCMPSuffix},
	}
	for _, tt := range tests {
		client, requests := cmpServer(t, http.StatusOK, cmpAnswer(t, "0d00000009000000", nil))
		_, _, err := client.Certificates(t.Context(), tt.keys...)
		if !errors.Is(err, pki.ErrCertificateNotFound) {
			t.Errorf("Certificates(%s) error = %v, want ErrCertificateNotFound", tt.name, err)
		}
		if len(*requests) != 2 || hex.EncodeToString((*requests)[0]) != tt.want {
			t.Errorf("Certificates(%s) sent %x, want %s and one more request", tt.name, *requests, tt.want)
		}
	}

	for _, keys := range [][]*dstu4145.PublicKey{nil, {first, second, first}, {nil}} {
		client, requests := cmpServer(t, http.StatusOK, nil)
		if _, _, err := client.Certificates(t.Context(), keys...); err == nil || len(*requests) != 0 {
			t.Errorf("Certificates(%d keys) error = %v after %d requests, want an error before any", len(keys), err, len(*requests))
		}
	}
}

// cmp-ukrgasbank.der is the answer of a real CA about ukrgasbank-tsp.der.
func TestCMPCertificates(t *testing.T) {
	cert := readCert(t, "ukrgasbank-tsp.der")
	client, _ := cmpServer(t, http.StatusOK, readTestdata(t, "cmp-ukrgasbank.der"))
	issued, others, err := client.Certificates(t.Context(), publicKeyOf(t, cert))
	if err != nil {
		t.Fatalf("Certificates(ukrgasbank-tsp.der) error = %v", err)
	}
	if len(issued) != 1 || !issued[0].Equal(cert) {
		t.Errorf("Certificates(ukrgasbank-tsp.der) issued %d certificates, want ukrgasbank-tsp.der", len(issued))
	}
	if len(others) != 2 {
		t.Errorf("Certificates(ukrgasbank-tsp.der) others = %d certificates, want 2", len(others))
	}

	// monobank answers with one certificate twice
	other := readCert(t, "monobank-ca.der")
	bundle, err := pki.MarshalCertificateBundle([]*x509.Certificate{cert, other, cert, other})
	if err != nil {
		t.Fatal(err)
	}
	client, _ = cmpServer(t, http.StatusOK, cmpAnswer(t, "0d00000001000000", bundle))
	issued, others, err = client.Certificates(t.Context(), publicKeyOf(t, cert))
	if err != nil || len(issued) != 1 || len(others) != 1 || !others[0].Equal(other) {
		t.Errorf("Certificates(answer with duplicates) = %d issued, %d others, %v, want 1 and 1", len(issued), len(others), err)
	}
}

// ca.vchasno.ua and ca.monobank.ua know vchasno-kupyna.der and
// monobank-cmp-kupyna512.der by the Kupyna identifier of the certificate only.
func TestCMPCertificatesKupyna(t *testing.T) {
	gost, kupyna := readCert(t, "ukrgasbank-tsp.der"), readCert(t, "vchasno-kupyna.der")
	bundle, err := pki.MarshalCertificateBundle([]*x509.Certificate{kupyna})
	if err != nil {
		t.Fatal(err)
	}
	gostAnswer, kupynaAnswer, notFound := readTestdata(t, "cmp-ukrgasbank.der"), cmpAnswer(t, "0d00000001000000", bundle), cmpAnswer(t, "0d00000009000000", nil)
	var asked []string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		name, answer := "unknown", notFound
		switch {
		case bytes.Contains(body, gost.SubjectKeyId):
			name, answer = "gost", gostAnswer
		case bytes.Contains(body, kupyna.SubjectKeyId):
			name, answer = "kupyna", kupynaAnswer
		}
		asked = append(asked, name)
		_, _ = w.Write(answer) // the client reads what arrives
	}))
	client := &pki.CMPClient{HTTPClient: srv.Client(), URL: srv.URL}
	tests := []struct {
		name  string
		certs []*x509.Certificate
		asked []string
	}{
		{"GOST certificate", []*x509.Certificate{gost}, []string{"gost"}},
		{"Kupyna certificate", []*x509.Certificate{kupyna}, []string{"unknown", "kupyna"}},
		{"one of each", []*x509.Certificate{gost, kupyna}, []string{"gost", "kupyna"}},
	}
	for _, tt := range tests {
		asked = nil
		var keys []*dstu4145.PublicKey
		for _, c := range tt.certs {
			keys = append(keys, publicKeyOf(t, c))
		}
		issued, _, err := client.Certificates(t.Context(), keys...)
		if err != nil || !slices.EqualFunc(issued, tt.certs, (*x509.Certificate).Equal) || !slices.Equal(asked, tt.asked) {
			t.Errorf("Certificates(%s) = %d certificates, %v after requests %q, want %d after %q", tt.name, len(issued), err, asked, len(tt.certs), tt.asked)
		}
	}
}

// What the first request found is not lost when the second one fails.
func TestCMPCertificatesSecondRequestFails(t *testing.T) {
	found, missing := readCert(t, "ukrgasbank-tsp.der"), readCert(t, "vchasno-kupyna.der")
	answer := readTestdata(t, "cmp-ukrgasbank.der")
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Contains(body, found.SubjectKeyId) {
			http.Error(w, "out of order", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(answer) // the client reads what arrives
	}))
	client := &pki.CMPClient{HTTPClient: srv.Client(), URL: srv.URL}
	issued, others, err := client.Certificates(t.Context(), publicKeyOf(t, found), publicKeyOf(t, missing))
	if err == nil || errors.Is(err, pki.ErrCertificateNotFound) {
		t.Errorf("Certificates(second request fails) error = %v, want that of the server", err)
	}
	if len(issued) != 1 || !issued[0].Equal(found) || len(others) != 2 {
		t.Errorf("Certificates(second request fails) = %d issued, %d others, want ukrgasbank-tsp.der and 2", len(issued), len(others))
	}
}

func TestCMPCertificatesRejects(t *testing.T) {
	good := readTestdata(t, "cmp-ukrgasbank.der")
	key := publicKeyOf(t, readCert(t, "ukrgasbank-tsp.der"))
	tests := []struct {
		name     string
		key      *dstu4145.PublicKey
		status   int
		answer   []byte
		notFound bool
	}{
		{"certificates of another key", publicKeyOf(t, readCert(t, "monobank-ca.der")), http.StatusOK, good, true},
		{"unknown result", key, http.StatusOK, cmpAnswer(t, "0d00000002000000", nil), false},
		{"another message", key, http.StatusOK, cmpAnswer(t, "0e00000001000000", nil), false},
		{"short header", key, http.StatusOK, cmpAnswer(t, "0d000000010000", nil), false},
		{"found without certificates", key, http.StatusOK, cmpAnswer(t, "0d00000001000000", nil), false},
		{"SignedData", key, http.StatusOK, readTestdata(t, "czo-test-t-kupyna.p7s"), false},
		{"HTML", key, http.StatusOK, []byte("<html>"), false},
		{"empty", key, http.StatusOK, nil, false},
		{"truncated", key, http.StatusOK, good[:len(good)-1], false},
		{"HTTP error", key, http.StatusInternalServerError, good, false},
	}
	for _, tt := range tests {
		client, _ := cmpServer(t, tt.status, tt.answer)
		issued, others, err := client.Certificates(t.Context(), tt.key)
		if err == nil || issued != nil || others != nil || errors.Is(err, pki.ErrCertificateNotFound) != tt.notFound {
			t.Errorf("Certificates(%s) = %d, %d certificates, %v, want an error, ErrCertificateNotFound: %v", tt.name, len(issued), len(others), err, tt.notFound)
		}
	}
}

func FuzzCMPAnswer(f *testing.F) {
	good, err := os.ReadFile(filepath.Join("testdata", "cmp-ukrgasbank.der"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte("0\x17\x06\x09*\x86H\x86\xf7\x0d\x01\x07\x01\xa0\x0a\x04\x08\x0d\x00\x00\x00\x09\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, answer []byte) {
		certs, err := pki.ParseCMPAnswer(answer)
		if err != nil && certs != nil {
			t.Errorf("ParseCMPAnswer(%x) = %d certificates with error %v", answer, len(certs), err)
		}
	})
}
