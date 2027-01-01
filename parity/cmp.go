package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/pki"
)

const cmpPassword = "123456" // of iit-123456.pfx

// cmpGen writes, for parity/uakep, what pki.CMPClient sends to a CMP server for
// the keys of the PKCS#12 file pfx and which certificates it reads from answer,
// a recorded answer about the key of the certificate cer:
//
//	K <PKCS#12> <password>
//	R <first key> <number of keys> <request>
//	A <answer>
//	C <certificate>                             each of the answer
//
// Only the first request of a lookup is written, by the GOST 34.311 identifier:
// ua-kep, as IIT, does not repeat it with the Kupyna one.
func cmpGen(pfx, answer, cer, path string) error {
	store, err := os.ReadFile(pfx) //nolint:gosec // G703: the operator names the file on the command line
	if err != nil {
		return err
	}
	body, err := os.ReadFile(answer) //nolint:gosec // G703: the operator names the file on the command line
	if err != nil {
		return err
	}
	cert, err := readCertificate(cer)
	if err != nil {
		return err
	}
	pub, err := pki.ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	p, err := pki.DecodePFX(store, cmpPassword)
	if err != nil {
		return err
	}
	if len(p.Keys) != 2 {
		return fmt.Errorf("%s has %d keys, want 2", pfx, len(p.Keys))
	}

	var requests [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests = append(requests, req)
		_, _ = w.Write(body) //nolint:gosec // G705: a recorded DER answer for the client below, no browser reads it; it reads what arrives
	}))
	defer srv.Close()
	client := &pki.CMPClient{URL: srv.URL, HTTPClient: srv.Client()}

	w := new(bytes.Buffer)
	fmt.Fprintln(w, "K", encode(store), cmpPassword)
	first, second := p.Keys[0].Public(), p.Keys[1].Public()
	for _, q := range []struct {
		first int
		keys  []*dstu4145.PublicKey
	}{{0, []*dstu4145.PublicKey{first, second}}, {0, []*dstu4145.PublicKey{first}}, {1, []*dstu4145.PublicKey{second}}} {
		requests = nil
		// the answer is about another key
		if _, _, err := client.Certificates(context.Background(), q.keys...); !errors.Is(err, pki.ErrCertificateNotFound) {
			return fmt.Errorf("CMP lookup of %d keys: %w", len(q.keys), err)
		}
		fmt.Fprintln(w, "R", q.first, len(q.keys), encode(requests[0]))
	}
	issued, others, err := client.Certificates(context.Background(), pub.Key)
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "A", encode(body))
	for _, c := range append(issued, others...) {
		fmt.Fprintln(w, "C", encode(c.Raw))
	}
	return os.WriteFile(path, w.Bytes(), 0o600) //nolint:gosec // G703: the operator names the file on the command line
}
