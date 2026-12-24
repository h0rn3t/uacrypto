package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"time"
)

var (
	oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
)

func isOCSPNonce(e pkix.Extension) bool { return e.Id.Equal(oidOCSPNonce) }

// errNoStatus reports an OCSP response about other certificates.
var errNoStatus = errors.New("pki: the OCSP response has no status for the certificate")

// An OCSPStatus is the status of a certificate in an OCSP response.
type OCSPStatus int

// The certificate statuses of RFC 6960.
const (
	OCSPGood OCSPStatus = iota
	OCSPRevoked
	OCSPUnknown // the responder knows nothing about the certificate
)

// An OCSPResponse is a verified OCSP response (RFC 6960) about one certificate.
type OCSPResponse struct {
	Status       OCSPStatus
	SerialNumber *big.Int
	ProducedAt   time.Time
	ThisUpdate   time.Time
	NextUpdate   time.Time // zero when the responder gives none

	// RevokedAt and RevocationReason, a CRLReason code, are set only for
	// OCSPRevoked; the reason is 0 (unspecified) when the responder gives none.
	RevokedAt        time.Time
	RevocationReason int

	Certificate *x509.Certificate // of the responder
	Raw         []byte            // the DER OCSPResponse

	basic       []byte // the DER BasicOCSPResponse inside Raw
	responderID []byte // the DER ResponderID
}

type singleResponse struct {
	CertID     certID
	Status     asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"optional,explicit,generalized,tag:0"`
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type certID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	KeyHash       []byte
	Serial        *big.Int
}

// newCertID returns the CertID of the certificate with serial issued by
// issuer: hashes of the issuer name and of its public key BIT STRING, made
// with alg and, for GOST 34.311, ДКЕ №1.
func newCertID(alg asn1.ObjectIdentifier, serial *big.Int, issuer *x509.Certificate) (certID, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if err := unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return certID{}, fmt.Errorf("pki: issuer SubjectPublicKeyInfo: %w", err)
	}
	id := certID{HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: alg}, Serial: serial}
	for _, f := range []struct {
		data []byte
		sum  *[]byte
	}{{issuer.RawSubject, &id.NameHash}, {spki.PublicKey.RightAlign(), &id.KeyHash}} {
		h, err := certIDHash(alg)
		if err != nil {
			return certID{}, err
		}
		h.Write(f.data)
		*f.sum = h.Sum(nil)
	}
	return id, nil
}

// ParseOCSPResponse parses and verifies a DER OCSP response about the
// certificate with serial issued by issuer. The response must be successful
// and carry a status for that certificate, with a signature (DSTU 4145, ECDSA
// or RSA) by issuer itself or by a certificate that issuer issued for OCSP signing
// (RFC 6960, 4.2.2.2) and that was valid when the response was produced. The
// CertID may be hashed with Kupyna or GOST 34.311.
//
// ParseOCSPResponse does not check how fresh the response is: compare
// ThisUpdate and NextUpdate with the time that matters to you. A signature
// that does not verify is ErrInvalidSignature.
func ParseOCSPResponse(der []byte, serial *big.Int, issuer *x509.Certificate) (*OCSPResponse, error) {
	resp, _, err := parseOCSPResponse(der, serial, issuer, nil)
	return resp, err
}

// An ocspMessage is a successful OCSP response before its signature is checked.
type ocspMessage struct {
	raw   []byte // the DER OCSPResponse
	der   []byte // the DER BasicOCSPResponse inside raw
	basic struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
		Certs     []asn1.RawValue `asn1:"optional,explicit,tag:0"`
	}
	data struct {
		Version     int `asn1:"optional,explicit,default:0,tag:0"`
		ResponderID asn1.RawValue
		ProducedAt  time.Time `asn1:"generalized"`
		Responses   []singleResponse
		Extensions  []pkix.Extension `asn1:"optional,explicit,tag:1"`
	}
}

func parseOCSPMessage(der []byte) (*ocspMessage, error) {
	var outer struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"optional,explicit,tag:0"`
	}
	if err := unmarshal(der, &outer); err != nil {
		return nil, fmt.Errorf("pki: OCSPResponse: %w", err)
	}
	if outer.Status != 0 {
		return nil, fmt.Errorf("pki: the OCSP responder refused the request: status %d", outer.Status)
	}
	if !outer.Bytes.Type.Equal(oidOCSPBasic) {
		return nil, fmt.Errorf("pki: OCSP response type %v is not basic", outer.Bytes.Type)
	}
	m := &ocspMessage{raw: der, der: outer.Bytes.Response}
	if err := unmarshal(m.der, &m.basic); err != nil {
		return nil, fmt.Errorf("pki: BasicOCSPResponse: %w", err)
	}
	if err := unmarshal(m.basic.TBS.FullBytes, &m.data); err != nil {
		return nil, fmt.Errorf("pki: OCSP ResponseData: %w", err)
	}
	return m, nil
}

// nonce returns the value of the nonce extension, nil when there is none.
func (m *ocspMessage) nonce() []byte {
	if i := slices.IndexFunc(m.data.Extensions, isOCSPNonce); i >= 0 {
		return m.data.Extensions[i].Value
	}
	return nil
}

// verify checks the signature of m and returns the responder, which it looks
// up in m, issuer and certs, and which may answer for issuer.
func (m *ocspMessage) verify(issuer *x509.Certificate, certs []*x509.Certificate) (*x509.Certificate, error) {
	pool := []*x509.Certificate{issuer}
	for _, raw := range m.basic.Certs {
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("pki: OCSP response certificate: %w", err)
		}
		pool = append(pool, c)
	}
	pool = append(pool, certs...)
	responder, err := findResponder(m.data.ResponderID, pool, func(c *x509.Certificate) error {
		return checkDataSignature(c, m.basic.Algorithm, m.basic.TBS.FullBytes, m.basic.Signature.RightAlign())
	})
	if err != nil {
		return nil, err
	}
	return responder, checkResponder(responder, issuer, m.data.ProducedAt)
}

// response returns r, one of the statuses of m, as an OCSPResponse.
func (m *ocspMessage) response(r singleResponse, responder *x509.Certificate) (*OCSPResponse, error) {
	resp := &OCSPResponse{
		SerialNumber: r.CertID.Serial,
		ProducedAt:   m.data.ProducedAt,
		ThisUpdate:   r.ThisUpdate,
		NextUpdate:   r.NextUpdate,
		Certificate:  responder,
		Raw:          m.raw,
		basic:        m.der,
		responderID:  m.data.ResponderID.FullBytes,
	}
	switch s := r.Status; {
	case s.Class == asn1.ClassContextSpecific && s.Tag == 0:
		resp.Status = OCSPGood
	case s.Class == asn1.ClassContextSpecific && s.Tag == 1:
		var revoked struct {
			Time   time.Time       `asn1:"generalized"`
			Reason asn1.Enumerated `asn1:"optional,explicit,tag:0"`
		}
		if _, err := asn1.UnmarshalWithParams(s.FullBytes, &revoked, "tag:1"); err != nil {
			return nil, fmt.Errorf("pki: OCSP RevokedInfo: %w", err)
		}
		resp.Status, resp.RevokedAt, resp.RevocationReason = OCSPRevoked, revoked.Time, int(revoked.Reason)
	case s.Class == asn1.ClassContextSpecific && s.Tag == 2:
		resp.Status = OCSPUnknown
	default:
		return nil, fmt.Errorf("pki: OCSP certificate status with tag %d", s.Tag)
	}
	return resp, nil
}

// parseOCSPResponse is ParseOCSPResponse that also looks the responder up in
// certs and returns the value of the nonce extension, nil when there is
// none. A response about other certificates is errNoStatus.
func parseOCSPResponse(der []byte, serial *big.Int, issuer *x509.Certificate, certs []*x509.Certificate) (*OCSPResponse, []byte, error) {
	m, err := parseOCSPMessage(der)
	if err != nil {
		return nil, nil, err
	}
	match := slices.IndexFunc(m.data.Responses, func(r singleResponse) bool {
		want, err := newCertID(r.CertID.HashAlgorithm.Algorithm, serial, issuer)
		// IIT writes an all-zero issuerKeyHash in Kupyna XAdES B-LTA (ЦЗО
		// example): read it as absent and match by the issuer name alone.
		// The response signature is still checked against the issuer below.
		keyHash := bytes.Equal(r.CertID.KeyHash, want.KeyHash) ||
			len(r.CertID.KeyHash) == len(want.KeyHash) && !slices.ContainsFunc(r.CertID.KeyHash, func(b byte) bool { return b != 0 })
		return err == nil && r.CertID.Serial.Cmp(serial) == 0 && bytes.Equal(r.CertID.NameHash, want.NameHash) && keyHash
	})
	if match < 0 {
		return nil, nil, fmt.Errorf("%w %x of %s", errNoStatus, serial, issuer.Subject)
	}
	responder, err := m.verify(issuer, certs)
	if err != nil {
		return nil, nil, err
	}
	resp, err := m.response(m.data.Responses[match], responder)
	if err != nil {
		return nil, nil, err
	}
	return resp, m.nonce(), nil
}

// findResponder returns the certificate in pool that id names and whose key
// verify accepts. Responders name themselves by subject or, as monobank
// does, by a key hash equal to the subjectKeyIdentifier.
func findResponder(id asn1.RawValue, pool []*x509.Certificate, verify func(*x509.Certificate) error) (*x509.Certificate, error) {
	var match func(*x509.Certificate) bool
	switch {
	case id.Class == asn1.ClassContextSpecific && id.Tag == 1:
		match = func(c *x509.Certificate) bool { return bytes.Equal(c.RawSubject, id.Bytes) }
	case id.Class == asn1.ClassContextSpecific && id.Tag == 2:
		var keyHash []byte
		if err := unmarshal(id.Bytes, &keyHash); err != nil {
			return nil, fmt.Errorf("pki: OCSP responder key hash: %w", err)
		}
		match = func(c *x509.Certificate) bool { return bytes.Equal(c.SubjectKeyId, keyHash) }
	default:
		return nil, fmt.Errorf("pki: OCSP responder identifier with tag %d", id.Tag)
	}
	var errs error
	for _, c := range pool {
		if !match(c) {
			continue
		}
		err := verify(c)
		if err == nil {
			return c, nil
		}
		errs = errors.Join(errs, err)
	}
	if errs == nil {
		return nil, errors.New("pki: the OCSP responder certificate is not in the response")
	}
	return nil, fmt.Errorf("pki: OCSP response signature: %w", errs)
}

// checkResponder checks that responder may answer for the certificates of
// issuer at producedAt.
func checkResponder(responder, issuer *x509.Certificate, producedAt time.Time) error {
	if responder.Equal(issuer) {
		return nil
	}
	if !bytes.Equal(responder.RawIssuer, issuer.RawSubject) || !slices.Contains(responder.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
		return fmt.Errorf("pki: %s is not an OCSP responder of %s", responder.Subject, issuer.Subject)
	}
	if err := CheckCertificateSignature(responder, issuer); err != nil {
		return fmt.Errorf("pki: OCSP responder certificate %s: %w", responder.Subject, err)
	}
	if producedAt.Before(responder.NotBefore) || producedAt.After(responder.NotAfter) {
		return fmt.Errorf("pki: OCSP responder certificate %s was not valid at %v", responder.Subject, producedAt)
	}
	return nil
}

// An OCSPClient asks OCSP responders (RFC 6960) about certificates over
// HTTP, as Ukrainian CAs serve them.
type OCSPClient struct {
	URL        string                // "": the first OCSP server named in the certificate
	HTTPClient *http.Client          // nil: a client with a 30-second timeout
	GOST34311  bool                  // force GOST 34.311 when CertIDHash is unset
	CertIDHash asn1.ObjectIdentifier // optional override: GOST 34.311 or Kupyna

	// Signer signs every request, for responders that serve authorized
	// requestors only. Nil sends unsigned requests. A refused signed request
	// is an error: it is never sent again unsigned.
	Signer *OCSPRequestSigner
}

// An OCSPRequestSigner signs OCSP requests (RFC 6960, 4.1.2) in the name of
// the subject of Certificate.
type OCSPRequestSigner struct {
	Certificate *x509.Certificate
	Key         crypto.Signer // as CMSSigner.Key
	Profile     SignatureProfile

	// Chain are further certificates to send along with Certificate, for a
	// responder that builds the path to a root.
	Chain []*x509.Certificate
}

// An OCSPQuery names a certificate to CheckBatch.
type OCSPQuery struct {
	Certificate *x509.Certificate
	Issuer      *x509.Certificate
}

// Check asks about cert, issued by issuer, with a random nonce, and returns
// the response after ParseOCSPResponse and a check that the responder echoed
// the nonce, which makes the response fresh. By default CertID uses the hash
// of the certificate's signature, or Kupyna-256 if unknown.
// With no URL, Check connects to
// the address the certificate names; set URL for a certificate you do not
// trust to name it.
func (c *OCSPClient) Check(ctx context.Context, cert, issuer *x509.Certificate) (*OCSPResponse, error) {
	_, nonce, body, err := c.ask(ctx, []OCSPQuery{{cert, issuer}})
	if err != nil {
		return nil, err
	}
	resp, echoed, err := parseOCSPResponse(body, cert.SerialNumber, issuer, nil)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(echoed, nonce) {
		return nil, errOCSPNonce
	}
	return resp, nil
}

var errOCSPNonce = errors.New("pki: the OCSP response does not carry the request nonce")

// maxClockSkew is how far the clock of an OCSP responder may be ahead.
const maxClockSkew = 5 * time.Minute

// CheckBatch asks one responder about several certificates in one request and
// returns the responses in the order of queries. The checks are those of Check
// and more: the response must hold exactly the requested certificates, each
// once, matched by the whole CertID (the hashes of the issuer name and key,
// and the serial number), in any order; the responder must be authorized for
// the issuer of every one; and every status must be in force now, its
// thisUpdate not ahead and its nextUpdate, if any, not passed. When any of
// this fails there are no statuses at all: a certificate missing from the
// answer is not good.
//
// Without URL, all certificates must name the same OCSP server first. Two
// queries about one certificate are an error.
func (c *OCSPClient) CheckBatch(ctx context.Context, queries []OCSPQuery) ([]*OCSPResponse, error) {
	if len(queries) == 0 {
		return nil, errors.New("pki: CheckBatch without certificates")
	}
	ids, nonce, body, err := c.ask(ctx, queries)
	if err != nil {
		return nil, err
	}
	m, err := parseOCSPMessage(body)
	if err != nil {
		return nil, err
	}
	if len(m.data.Responses) != len(ids) {
		return nil, fmt.Errorf("pki: the OCSP response has %d statuses for %d certificates", len(m.data.Responses), len(ids))
	}
	if !bytes.Equal(m.nonce(), nonce) {
		return nil, errOCSPNonce
	}
	now := time.Now()
	if m.data.ProducedAt.After(now.Add(maxClockSkew)) {
		return nil, fmt.Errorf("pki: the OCSP response is of the future, %v", m.data.ProducedAt)
	}
	out := make([]*OCSPResponse, len(ids))
	responders := map[*x509.Certificate]*x509.Certificate{} // by issuer
	for i, id := range ids {
		found := slices.IndexFunc(m.data.Responses, func(r singleResponse) bool { return r.CertID.equal(id) })
		if found < 0 {
			// as there are as many statuses as certificates, this also catches one given twice
			return nil, fmt.Errorf("%w %x of %s", errNoStatus, id.Serial, queries[i].Issuer.Subject)
		}
		r := m.data.Responses[found]
		if r.ThisUpdate.After(now.Add(maxClockSkew)) || !r.NextUpdate.IsZero() && r.NextUpdate.Before(now) {
			return nil, fmt.Errorf("pki: the OCSP status of %x is for %v to %v, not for now", id.Serial, r.ThisUpdate, r.NextUpdate)
		}
		issuer := queries[i].Issuer
		if responders[issuer] == nil {
			if responders[issuer], err = m.verify(issuer, nil); err != nil {
				return nil, err
			}
		}
		if out[i], err = m.response(r, responders[issuer]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (id certID) equal(other certID) bool {
	return id.HashAlgorithm.Algorithm.Equal(other.HashAlgorithm.Algorithm) && id.Serial.Cmp(other.Serial) == 0 &&
		bytes.Equal(id.NameHash, other.NameHash) && bytes.Equal(id.KeyHash, other.KeyHash)
}

// ask sends one request about queries and returns their CertIDs, the value of
// the nonce extension it sent and the answer.
func (c *OCSPClient) ask(ctx context.Context, queries []OCSPQuery) (ids []certID, nonce, answer []byte, err error) {
	url := c.URL
	for i, q := range queries {
		if q.Certificate == nil || q.Issuer == nil {
			return nil, nil, nil, errors.New("pki: OCSP query without a certificate or its issuer")
		}
		if c.URL == "" {
			if len(q.Certificate.OCSPServer) == 0 {
				return nil, nil, nil, fmt.Errorf("pki: certificate %s names no OCSP server", q.Certificate.Subject)
			}
			if i > 0 && q.Certificate.OCSPServer[0] != url {
				return nil, nil, nil, fmt.Errorf("pki: certificate %s names another OCSP server than the first one", q.Certificate.Subject)
			}
			url = q.Certificate.OCSPServer[0]
		}
		alg, err := c.certIDAlgorithm(q.Certificate)
		if err != nil {
			return nil, nil, nil, err
		}
		id, err := newCertID(alg, q.Certificate.SerialNumber, q.Issuer)
		if err != nil {
			return nil, nil, nil, err
		}
		if slices.ContainsFunc(ids, id.equal) {
			return nil, nil, nil, fmt.Errorf("pki: certificate %x of %s is asked about twice", id.Serial, q.Issuer.Subject)
		}
		ids = append(ids, id)
	}
	random := make([]byte, 16)
	_, _ = rand.Read(random) // never fails since Go 1.24
	if nonce, err = asn1.Marshal(random); err != nil {
		return nil, nil, nil, fmt.Errorf("pki: OCSP nonce: %w", err)
	}
	req, err := marshalOCSPRequest(ctx, ids, nonce, c.Signer)
	if err != nil {
		return nil, nil, nil, err
	}
	answer, err = post(ctx, c.HTTPClient, "OCSP responder", url, "application/ocsp-request", req)
	return ids, nonce, answer, err
}

// certIDAlgorithm returns the hash of the CertID of cert, as Check describes.
func (c *OCSPClient) certIDAlgorithm(cert *x509.Certificate) (asn1.ObjectIdentifier, error) {
	alg := c.CertIDHash
	switch {
	case len(alg) != 0:
		if !alg.Equal(oidGOST34311) && !alg.Equal(oidKupyna256) && !alg.Equal(oidKupyna384) && !alg.Equal(oidKupyna512) {
			return nil, fmt.Errorf("pki: OCSP CertID hash %v: %w", alg, x509.ErrUnsupportedAlgorithm)
		}
		return alg, nil
	case c.GOST34311:
		return oidGOST34311, nil
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if unmarshal(cert.Raw, &outer) != nil {
		return oidKupyna256, nil
	}
	if alg, _, err := signatureScheme(outer.Algorithm.Algorithm); err == nil {
		return alg, nil
	}
	if spec, _, err := parseClassicSignature(outer.Algorithm, nil); err == nil {
		return spec.digest, nil
	}
	return oidKupyna256, nil
}

// marshalOCSPRequest returns the DER OCSPRequest about ids with the nonce
// extension of value nonce, signed by signer unless it is nil.
func marshalOCSPRequest(ctx context.Context, ids []certID, nonce []byte, signer *OCSPRequestSigner) ([]byte, error) {
	type request struct{ CertID certID }
	tbsRequest := struct {
		Requestor  asn1.RawValue `asn1:"optional"`
		Requests   []request
		Extensions []pkix.Extension `asn1:"explicit,tag:2"`
	}{Extensions: []pkix.Extension{{Id: oidOCSPNonce, Value: nonce}}}
	for _, id := range ids {
		tbsRequest.Requests = append(tbsRequest.Requests, request{id})
	}
	type signature struct {
		Algorithm asn1.RawValue
		Signature asn1.BitString
		Certs     []asn1.RawValue `asn1:"explicit,tag:0"`
	}
	message := struct {
		TBS       asn1.RawValue
		Signature asn1.RawValue `asn1:"optional"`
	}{}
	var key *signingKey
	if signer != nil {
		if signer.Certificate == nil {
			return nil, errors.New("pki: OCSP request signer without a certificate")
		}
		var err error
		if key, err = newSigningKey(signer.Key, signer.Profile, signer.Certificate.RawSubjectPublicKeyInfo, "OCSP requestor"); err != nil {
			return nil, err
		}
		// requestorName [1] EXPLICIT GeneralName, a directoryName: a signed request must have one
		name, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: signer.Certificate.RawSubject})
		if err != nil {
			return nil, fmt.Errorf("pki: OCSP requestor name: %w", err)
		}
		tbsRequest.Requestor = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: name}
	}
	tbs, err := asn1.Marshal(tbsRequest)
	if err != nil {
		return nil, fmt.Errorf("pki: OCSPRequest: %w", err)
	}
	message.TBS = asn1.RawValue{FullBytes: tbs}
	if key != nil {
		alg, err := key.algorithmDER()
		if err != nil {
			return nil, err
		}
		sig, err := key.signData(ctx, rand.Reader, tbs)
		if err != nil {
			return nil, err
		}
		s := signature{Algorithm: asn1.RawValue{FullBytes: alg}, Signature: sig}
		for _, cert := range append([]*x509.Certificate{signer.Certificate}, signer.Chain...) {
			s.Certs = append(s.Certs, asn1.RawValue{FullBytes: cert.Raw})
		}
		der, err := asn1.Marshal(s)
		if err != nil {
			return nil, fmt.Errorf("pki: OCSP request signature: %w", err)
		}
		message.Signature = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
	}
	der, err := asn1.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("pki: OCSPRequest: %w", err)
	}
	return der, nil
}
