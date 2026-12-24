package pki_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/h0rn3t/uacrypto/pki"
)

// batchResponder answers OCSP requests as responder: certificate 10 is good,
// 11 revoked, 12 unknown. edit changes the response before it is signed, and
// authorized, when not nil, are the only requestors it serves.
type batchResponder struct {
	responder  party
	authorized []*x509.Certificate
	edit       func(*pki.OCSPResponseTemplate)
	change     func(request []byte) []byte
	requests   int
	lastSigned bool
	authErr    error
}

func (b *batchResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.requests++
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if b.change != nil {
		body = b.change(body)
	}
	req, err := pki.ParseOCSPRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	b.lastSigned = req.Signed
	if b.authorized != nil {
		if _, b.authErr = req.Authenticate(b.authorized); b.authErr != nil {
			_, _ = w.Write([]byte{0x30, 0x03, 0x0a, 0x01, 0x06}) // unauthorized; the client reads what arrives
			return
		}
	}
	now := time.Now()
	tmpl := &pki.OCSPResponseTemplate{ProducedAt: now, Nonce: req.Nonce}
	for _, id := range req.CertIDs {
		single := pki.OCSPSingleResponse{CertID: id, Status: pki.OCSPUnknown, ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
		switch id.SerialNumber.Int64() {
		case 10:
			single.Status = pki.OCSPGood
		case 11:
			single.Status, single.RevokedAt, single.RevocationReason = pki.OCSPRevoked, now.Add(-time.Hour), 1
		}
		tmpl.Responses = append(tmpl.Responses, single)
	}
	if b.edit != nil {
		b.edit(tmpl)
	}
	resp, err := pki.IssueOCSPResponse(r.Context(), rand.Reader, tmpl, b.responder.cert, b.responder.key, b.responder.profile)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(resp) // the client reads what arrives
}

func batchQueries(issuer *x509.Certificate, serials ...int64) []pki.OCSPQuery {
	var queries []pki.OCSPQuery
	for _, s := range serials {
		queries = append(queries, pki.OCSPQuery{Certificate: &x509.Certificate{SerialNumber: big.NewInt(s), OCSPServer: []string{"http://ocsp.example/"}}, Issuer: issuer})
	}
	return queries
}

func newBatchClient(t *testing.T, b *batchResponder) *pki.OCSPClient {
	t.Helper()
	return &pki.OCSPClient{HTTPClient: httptest.NewTestServer(t, b).Client()}
}

func TestOCSPCheckBatch(t *testing.T) {
	for _, profile := range []pki.SignatureProfile{pki.DSTU4145Kupyna256, pki.ECDSASHA256, pki.RSAPSSSHA256} {
		ca := newParty(t, nil, "ЦСК", profile, nil)
		b := &batchResponder{responder: ca, edit: func(r *pki.OCSPResponseTemplate) { slices.Reverse(r.Responses) }}
		got, err := newBatchClient(t, b).CheckBatch(t.Context(), batchQueries(ca.cert, 12, 10, 11))
		if err != nil {
			t.Fatalf("CheckBatch(%v) error = %v", profile, err)
		}
		want := []pki.OCSPStatus{pki.OCSPUnknown, pki.OCSPGood, pki.OCSPRevoked}
		for i, r := range got {
			if r.Status != want[i] || r.SerialNumber.Int64() != []int64{12, 10, 11}[i] || !r.Certificate.Equal(ca.cert) {
				t.Errorf("CheckBatch(%v)[%d] = status %v of %v, want %v", profile, i, r.Status, r.SerialNumber, want[i])
			}
		}
		if got[2].RevocationReason != 1 || got[2].RevokedAt.IsZero() || b.requests != 1 || b.lastSigned {
			t.Errorf("CheckBatch(%v): reason %d at %v in %d requests, signed %v", profile, got[2].RevocationReason, got[2].RevokedAt, b.requests, b.lastSigned)
		}
		// the statuses are evidence of their own, as Check returns them
		if _, err := pki.ParseOCSPResponse(got[1].Raw, big.NewInt(10), ca.cert); err != nil {
			t.Errorf("ParseOCSPResponse(%v) error = %v", profile, err)
		}
	}
}

func TestOCSPCheckBatchRejects(t *testing.T) {
	ca := newParty(t, nil, "ЦСК", pki.ECDSASHA256, nil)
	leaf := func(eku ...x509.ExtKeyUsage) party {
		return newParty(t, &ca, "OCSP", pki.ECDSASHA256, func(c *x509.Certificate) {
			c.IsCA, c.KeyUsage, c.ExtKeyUsage = false, x509.KeyUsageDigitalSignature, eku
		})
	}
	authorized, wrongUse := leaf(x509.ExtKeyUsageOCSPSigning), leaf(x509.ExtKeyUsageTimeStamping)
	stranger := newParty(t, nil, "OCSP", pki.ECDSASHA256, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning} })
	now := time.Now()
	for _, tt := range []struct {
		name      string
		responder party
		edit      func(*pki.OCSPResponseTemplate)
		ok        bool
	}{
		{"as asked", ca, nil, true},
		{"authorized responder", authorized, nil, true},
		{"missing", ca, func(r *pki.OCSPResponseTemplate) { r.Responses = r.Responses[1:] }, false},
		{"repeated", ca, func(r *pki.OCSPResponseTemplate) { r.Responses[1] = r.Responses[0] }, false},
		{"one more", ca, func(r *pki.OCSPResponseTemplate) { r.Responses = append(r.Responses, r.Responses[0]) }, false},
		{"another serial", ca, func(r *pki.OCSPResponseTemplate) {
			r.Responses[1].CertID.Raw, r.Responses[1].CertID.SerialNumber = nil, big.NewInt(13)
		}, false},
		{"another issuer key", ca, func(r *pki.OCSPResponseTemplate) {
			id := &r.Responses[1].CertID
			id.Raw, id.IssuerKeyHash = nil, make([]byte, len(id.IssuerKeyHash)) // the form Check takes from IIT
		}, false},
		{"another hash algorithm", ca, func(r *pki.OCSPResponseTemplate) {
			r.Responses[1].CertID.Raw, r.Responses[1].CertID.HashAlgorithm = nil, oidGOST34311
		}, false},
		{"another nonce", ca, func(r *pki.OCSPResponseTemplate) { r.Nonce = mustMarshal(t, []byte("nonce")) }, false},
		{"no nonce", ca, func(r *pki.OCSPResponseTemplate) { r.Nonce = nil }, false},
		{"expired status", ca, func(r *pki.OCSPResponseTemplate) {
			r.Responses[1].ThisUpdate, r.Responses[1].NextUpdate = now.Add(-2*time.Hour), now.Add(-time.Hour)
		}, false},
		{"future status", ca, func(r *pki.OCSPResponseTemplate) { r.Responses[1].ThisUpdate = now.Add(time.Hour) }, false},
		{"future response", ca, func(r *pki.OCSPResponseTemplate) { r.ProducedAt = now.Add(time.Hour) }, false},
		{"no nextUpdate", ca, func(r *pki.OCSPResponseTemplate) { r.Responses[1].NextUpdate = time.Time{} }, true},
		{"responder for another purpose", wrongUse, nil, false},
		{"responder of another CA", stranger, nil, false},
	} {
		b := &batchResponder{responder: tt.responder, edit: tt.edit}
		got, err := newBatchClient(t, b).CheckBatch(t.Context(), batchQueries(ca.cert, 10, 11))
		if (err == nil) != tt.ok || (got != nil) != tt.ok {
			t.Errorf("CheckBatch(%s) = %d statuses, %v, want success %v", tt.name, len(got), err, tt.ok)
		}
	}

	b := &batchResponder{responder: ca}
	client := newBatchClient(t, b)
	otherServer := batchQueries(ca.cert, 10, 11)
	otherServer[1].Certificate.OCSPServer = []string{"http://other.example/"}
	noServer := batchQueries(ca.cert, 10)
	noServer[0].Certificate.OCSPServer = nil
	for name, queries := range map[string][]pki.OCSPQuery{
		"none": nil, "twice": batchQueries(ca.cert, 10, 11, 10), "two servers": otherServer, "no server": noServer,
		"no issuer": {{Certificate: ca.cert}}, "no certificate": {{Issuer: ca.cert}},
	} {
		if got, err := client.CheckBatch(t.Context(), queries); err == nil {
			t.Errorf("CheckBatch(%s) = %d statuses, want an error", name, len(got))
		}
	}
	if b.requests != 0 {
		t.Errorf("%d requests were sent for bad queries", b.requests)
	}
	// one serial number under two issuers is two certificates
	other := newParty(t, nil, "інший ЦСК", pki.ECDSASHA256, nil)
	if _, err := client.CheckBatch(t.Context(), append(batchQueries(ca.cert, 10), batchQueries(other.cert, 10)...)); err == nil {
		t.Error("CheckBatch took a status of another CA from a responder it did not authorize")
	}
}

func TestOCSPSignedRequest(t *testing.T) {
	ca := newParty(t, nil, "ЦСК", pki.DSTU4145GOST34311, nil)
	for _, profile := range []pki.SignatureProfile{pki.DSTU4145GOST34311, pki.DSTU4145Kupyna256, pki.ECDSASHA384, pki.RSAPSSSHA256} {
		requestor := newParty(t, &ca, "запитувач", profile, nil)
		b := &batchResponder{responder: ca, authorized: []*x509.Certificate{ca.cert, requestor.cert}}
		client := newBatchClient(t, b)
		client.Signer = &pki.OCSPRequestSigner{Certificate: requestor.cert, Key: requestor.key, Profile: profile}
		if _, err := client.CheckBatch(t.Context(), batchQueries(ca.cert, 10, 11)); err != nil || !b.lastSigned {
			t.Errorf("CheckBatch(signed with %v) error = %v, signed %v", profile, err, b.lastSigned)
		}
		single := batchQueries(ca.cert, 10)[0]
		if r, err := client.Check(t.Context(), single.Certificate, single.Issuer); err != nil || r.Status != pki.OCSPGood || !b.lastSigned {
			t.Errorf("Check(signed with %v) = %v, %v, want good", profile, r, err)
		}
	}
}

func TestOCSPSignedRequestRejects(t *testing.T) {
	ca := newParty(t, nil, "ЦСК", pki.ECDSASHA256, nil)
	requestor := newParty(t, &ca, "запитувач", pki.ECDSASHA256, nil)
	namesake := newParty(t, &ca, "запитувач", pki.ECDSASHA256, nil)
	expired := newParty(t, &ca, "запитувач", pki.ECDSASHA256, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	})
	serial := func(from, to byte) func([]byte) []byte { // changes the serial number 11 of the request
		return func(b []byte) []byte {
			at := bytes.LastIndex(b[:len(b)/2], []byte{0x02, 0x01, from})
			if at < 0 {
				t.Error("the serial number is not in the request")
				return b
			}
			b[at+2] = to
			return b
		}
	}
	for _, tt := range []struct {
		name       string
		signer     *party
		authorized []*x509.Certificate
		change     func([]byte) []byte
		want       error
	}{
		{"unauthorized key", &namesake, []*x509.Certificate{requestor.cert}, nil, pki.ErrUntrusted},
		{"expired certificate", &expired, []*x509.Certificate{expired.cert}, nil, pki.ErrExpired},
		{"unsigned", nil, []*x509.Certificate{requestor.cert}, nil, pki.ErrUnsignedRequest},
		{"changed serial number", &requestor, []*x509.Certificate{requestor.cert}, serial(11, 10), pki.ErrInvalidSignature},
	} {
		b := &batchResponder{responder: ca, authorized: tt.authorized, change: tt.change}
		client := newBatchClient(t, b)
		if tt.signer != nil {
			client.Signer = &pki.OCSPRequestSigner{Certificate: tt.signer.cert, Key: tt.signer.key, Profile: tt.signer.profile}
		}
		if got, err := client.CheckBatch(t.Context(), batchQueries(ca.cert, 12, 11)); err == nil || got != nil {
			t.Errorf("CheckBatch(%s) = %d statuses, %v, want an error", tt.name, len(got), err)
		}
		if !errors.Is(b.authErr, tt.want) {
			t.Errorf("Authenticate(%s) error = %v, want %v", tt.name, b.authErr, tt.want)
		}
		if b.requests != 1 || b.lastSigned != (tt.signer != nil) {
			t.Errorf("%s: %d requests, the last signed %v, want one and no unsigned retry", tt.name, b.requests, b.lastSigned)
		}
	}

	b := &batchResponder{responder: ca}
	client := newBatchClient(t, b)
	for name, s := range map[string]*pki.OCSPRequestSigner{
		"key of another certificate": {Certificate: requestor.cert, Key: namesake.key, Profile: pki.ECDSASHA256},
		"no certificate":             {Key: requestor.key, Profile: pki.ECDSASHA256},
		"no profile":                 {Certificate: requestor.cert, Key: requestor.key},
	} {
		client.Signer = s
		if _, err := client.CheckBatch(t.Context(), batchQueries(ca.cert, 10)); err == nil {
			t.Errorf("CheckBatch(%s) error = nil", name)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client.Signer = &pki.OCSPRequestSigner{Certificate: requestor.cert, Key: requestor.key, Profile: requestor.profile}
	if _, err := client.CheckBatch(ctx, batchQueries(ca.cert, 10)); !errors.Is(err, context.Canceled) {
		t.Errorf("CheckBatch(cancelled) error = %v, want context.Canceled", err)
	}
	if b.requests != 0 {
		t.Errorf("%d requests were sent that could not be signed", b.requests)
	}
}

func TestMergeRevocationLists(t *testing.T) {
	ca := newParty(t, nil, "ЦСК", pki.DSTU4145GOST34311, nil)
	now := time.Now().UTC().Truncate(time.Second)
	scope := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x03, 0x81, 0x01, 0xff}} // onlyContainsUserCerts
	create := func(issuer party, number, base int64, edit func(*x509.RevocationList), entries ...x509.RevocationListEntry) *x509.RevocationList {
		t.Helper()
		tmpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now, NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: entries}
		if base > 0 {
			tmpl.ExtraExtensions = []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: mustMarshal(t, big.NewInt(base))}}
		}
		if edit != nil {
			edit(tmpl)
		}
		der, err := pki.IssueRevocationList(t.Context(), rand.Reader, tmpl, issuer.cert, issuer.key, issuer.profile)
		if err != nil {
			t.Fatal(err)
		}
		crl, err := pki.ParseRevocationList(der, issuer.cert)
		if err != nil {
			t.Fatal(err)
		}
		return crl
	}
	entry := func(serial int64, minutes, reason int) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: now.Add(-time.Duration(minutes) * time.Minute), ReasonCode: reason}
	}
	full := create(ca, 10, 0, nil, entry(1, 50, 6), entry(2, 50, 6), entry(3, 50, 1), entry(4, 50, 6), entry(4, 40, 1))
	delta := create(ca, 12, 9, nil, entry(6, 5, 4), entry(1, 10, 8), entry(2, 10, 1), entry(5, 10, 1), entry(7, 10, 8))
	fullRaw, deltaRaw := bytes.Clone(full.Raw), bytes.Clone(delta.Raw)

	merged, err := pki.MergeRevocationLists(full, delta, ca.cert, time.Time{})
	if err != nil {
		t.Fatalf("MergeRevocationLists error = %v", err)
	}
	type revocation struct{ serial, reason int }
	var got []revocation
	for _, e := range merged {
		got = append(got, revocation{int(e.SerialNumber.Int64()), e.ReasonCode})
	}
	// 1 released, 2 replaced, 3 kept, 4 by its later entry, 6 and 5 added, 7 was never there
	if want := []revocation{{2, 1}, {3, 1}, {4, 1}, {6, 4}, {5, 1}}; !slices.Equal(got, want) {
		t.Errorf("MergeRevocationLists = %v, want %v", got, want)
	}
	for serial := int64(1); serial <= 8; serial++ {
		want, revoked, err := pki.RevocationStatus(big.NewInt(serial), full, delta)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(merged, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Int64() == serial })
		if revoked != (i >= 0) || revoked && (merged[i].ReasonCode != want.ReasonCode || !merged[i].RevocationTime.Equal(want.RevocationTime)) {
			t.Errorf("certificate %d: merged at %d, RevocationStatus = %+v, %v", serial, i, want, revoked)
		}
	}
	for i := range merged {
		merged[i].SerialNumber.SetInt64(99)
		clear(merged[i].Raw)
	}
	if !bytes.Equal(full.Raw, fullRaw) || !bytes.Equal(delta.Raw, deltaRaw) || full.RevokedCertificateEntries[0].SerialNumber.Int64() != 1 {
		t.Error("the merged entries share memory with the lists")
	}

	// the CRLs the ЦЗО published on one day; at is within both
	czo := readCert(t, "czo-2020.der")
	czoFull, err := pki.ParseRevocationList(readTestdata(t, "czo-2020-full.crl"), czo)
	if err != nil {
		t.Fatal(err)
	}
	czoDelta, err := pki.ParseRevocationList(readTestdata(t, "czo-2020-delta.crl"), czo)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := pki.MergeRevocationLists(czoFull, czoDelta, czo, czoDelta.ThisUpdate.Add(time.Minute)); err != nil || len(entries) != 2 {
		t.Errorf("MergeRevocationLists(ЦЗО) = %d entries, %v, want the 2 of the full CRL", len(entries), err)
	}

	other := newParty(t, nil, "ЦСК", pki.DSTU4145GOST34311, nil) // the same name, another key
	scoped := func(l *x509.RevocationList) { l.ExtraExtensions = append(l.ExtraExtensions, scope) }
	if _, err := pki.MergeRevocationLists(create(ca, 10, 0, scoped), create(ca, 11, 10, scoped), ca.cert, now); err != nil {
		t.Errorf("MergeRevocationLists(one scope) error = %v", err)
	}
	forged := *delta
	forged.RevokedCertificateEntries = nil // the signed bytes count, not the fields
	if entries, err := pki.MergeRevocationLists(full, &forged, ca.cert, now); err != nil || len(entries) != 5 {
		t.Errorf("MergeRevocationLists(fields changed) = %d entries, %v, want the 5 of the signed lists", len(entries), err)
	}
	for name, tt := range map[string]struct {
		full, delta *x509.RevocationList
		at          time.Time
	}{
		"nil delta":           {full, nil, now},
		"nil full":            {nil, delta, now},
		"two full CRLs":       {full, create(ca, 11, 0, nil), now},
		"two deltas":          {delta, delta, now},
		"delta of another CA": {full, create(other, 12, 9, nil), now},
		"base too new":        {full, create(ca, 12, 11, nil), now},
		"full newer":          {create(ca, 13, 0, nil), delta, now},
		"another scope":       {full, create(ca, 12, 9, scoped), now},
		"later":               {full, delta, now.Add(2 * time.Hour)},
		"earlier":             {full, delta, now.Add(-time.Minute)},
		"expired delta":       {full, create(ca, 12, 9, func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = now.Add(-2*time.Hour), now.Add(-time.Hour) }), now},
		"indirect": {create(ca, 10, 0, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: scope.Id, Critical: true, Value: []byte{0x30, 0x03, 0x84, 0x01, 0xff}}}
		}), delta, now},
		"unknown critical extension": {full, create(ca, 12, 9, func(l *x509.RevocationList) {
			l.ExtraExtensions = append(l.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: []byte{5, 0}})
		}), now},
		"critical entry extension": {full, create(ca, 12, 9, nil, x509.RevocationListEntry{SerialNumber: big.NewInt(1), RevocationTime: now,
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0}}}}), now},
	} {
		if entries, err := pki.MergeRevocationLists(tt.full, tt.delta, ca.cert, tt.at); err == nil {
			t.Errorf("MergeRevocationLists(%s) = %d entries, want an error", name, len(entries))
		}
	}
}
