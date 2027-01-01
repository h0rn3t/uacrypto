package pki

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
)

// The certificate lookup of IIT CMP servers: a CMS data with little-endian
// 32-bit words around the key identifiers, not a PKIMessage of RFC 4210. The
// layout is what the IIT library sends; jkurwa (lib/services/cmp.js) sends the
// same bytes. UAPKI (Uapki.Cmp.cs), which names the fields, writes four key
// identifiers and not three, and qca.ukrgasbank.com then misses the flags.
const (
	cmpLookup   = 13 // the message type, in the request and in the answer
	cmpFound    = 1  // the result in the answer
	cmpNotFound = 9
	cmpHeader   = 8 // the message type and the result
	cmpKeyIDLen = 32
)

// A CMPClient asks the CMP server of a Ukrainian CA for the certificates of
// a key over HTTP, as GetCertificatesByKeyInfo of the IIT library does. The
// protocol is IIT's own and has no public specification: it is not the
// Certificate Management Protocol of RFC 4210, and it only looks certificates
// up, it does not request or revoke them.
type CMPClient struct {
	URL        string       // such as http://ca.diia.gov.ua/services/cmp/
	HTTPClient *http.Client // nil: a client with a 30-second timeout
}

// Certificates asks the CA for the certificates of keys, one or two: as a
// rule the signature key and the key agreement key of one owner. issued are
// the certificates of the answer whose public key is one of keys, in its
// order; a key may have several, also expired ones. others are the rest,
// without duplicates: the CA, its servers and, as some CAs answer, other
// certificates of the same owner. A key that the CA does not know is no error
// when it knows the other one: compare issued with keys.
//
// The key is asked for by its GOST 34.311 identifier, as IIT asks, and, when
// that finds no certificate of it, by the Kupyna-256 one: CAs that sign with
// Kupyna know their certificates by that alone. When the second request
// fails, the certificates that the first one found are returned with the error.
//
// The answer is not signed and comes over plain HTTP, so the certificates are
// candidates: check them with VerifyCertificate against roots you trust.
// ErrCertificateNotFound means that the CA has no certificate of keys. The
// CA learns the identifiers of the keys, the hashes of the public keys.
func (c *CMPClient) Certificates(ctx context.Context, keys ...*dstu4145.PublicKey) (issued, others []*x509.Certificate, err error) {
	if len(keys) == 0 || len(keys) > 2 {
		return nil, nil, fmt.Errorf("pki: CMP request for %d keys, want 1 or 2", len(keys))
	}
	if slices.Contains(keys, nil) {
		return nil, nil, errors.New("pki: CMP request for a nil key")
	}
	missing := slices.Clone(keys)
	for _, profile := range []SignatureProfile{DSTU4145GOST34311, DSTU4145Kupyna256} {
		certs, err := c.lookup(ctx, missing, profile)
		if err != nil && !errors.Is(err, ErrCertificateNotFound) {
			return issued, others, err
		}
		for _, cert := range certs {
			if slices.ContainsFunc(issued, cert.Equal) || slices.ContainsFunc(others, cert.Equal) {
				continue
			}
			pub, err := ParsePublicKey(cert.RawSubjectPublicKeyInfo)
			ofCert := func(k *dstu4145.PublicKey) bool { return err == nil && samePublicKey(pub, k) }
			if !slices.ContainsFunc(keys, ofCert) {
				others = append(others, cert) // among them keys of other algorithms
				continue
			}
			issued = append(issued, cert)
			missing = slices.DeleteFunc(missing, ofCert)
		}
		if len(missing) == 0 {
			break
		}
	}
	if len(issued) == 0 {
		return nil, nil, fmt.Errorf("pki: the CMP server has no certificate of the key: %w", ErrCertificateNotFound)
	}
	return issued, others, nil
}

// lookup asks for the certificates of keys by the subject key identifiers
// that a CA signing with profile gives them.
func (c *CMPClient) lookup(ctx context.Context, keys []*dstu4145.PublicKey, profile SignatureProfile) ([]*x509.Certificate, error) {
	req, err := cmpRequest(keys, profile)
	if err != nil {
		return nil, err
	}
	// IIT names no content type
	body, err := post(ctx, c.HTTPClient, "CMP server", c.URL, "", req)
	if err != nil {
		return nil, err
	}
	return parseCMPAnswer(body)
}

// cmpRequest returns the request of lookup.
func cmpRequest(keys []*dstu4145.PublicKey, profile SignatureProfile) ([]byte, error) {
	var ids [][]byte
	for _, k := range keys {
		spki, err := MarshalPublicKey(&PublicKey{Key: k, DKE: dstu9311.DKE1()})
		if err != nil {
			return nil, err
		}
		id, err := subjectKeyID(spki, profileSpecs[profile])
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) == 1 {
		ids = append(ids, ids[0]) // IIT writes the only key twice
	}

	msg := binary.LittleEndian.AppendUint32(nil, cmpLookup)
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = binary.LittleEndian.AppendUint32(msg, 2)
	msg = append(msg, slices.Concat(ids...)...)
	msg = append(msg, make([]byte, cmpKeyIDLen)...) // a third identifier, always empty
	for _, flag := range []uint32{
		1, // Chain: with the certificates of the CA
		1, // IncludeAll: with those of its CMP, TSP and OCSP servers
		0, // SignResponse: as IIT; servers differ: another form of answer, unsigned, or HTTP 500
	} {
		msg = binary.LittleEndian.AppendUint32(msg, flag)
	}
	der, err := asn1.Marshal(cmpContentInfo{oidData, msg})
	if err != nil {
		return nil, fmt.Errorf("pki: CMP request: %w", err)
	}
	return der, nil
}

type cmpContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content []byte `asn1:"explicit,tag:0"`
}

// parseCMPAnswer returns the certificates in the answer of a CMP server.
func parseCMPAnswer(body []byte) ([]*x509.Certificate, error) {
	der, err := toDER(body)
	if err != nil {
		return nil, fmt.Errorf("pki: CMP answer: %w", err)
	}
	var ci cmpContentInfo
	if err := unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("pki: CMP answer: %w", err)
	}
	if !ci.Type.Equal(oidData) || len(ci.Content) < cmpHeader || binary.LittleEndian.Uint32(ci.Content) != cmpLookup {
		return nil, errors.New("pki: the CMP server did not answer a certificate lookup")
	}
	switch result := binary.LittleEndian.Uint32(ci.Content[4:]); result {
	case cmpFound:
	case cmpNotFound:
		return nil, ErrCertificateNotFound
	default:
		return nil, fmt.Errorf("pki: the CMP server refused the request: result %d", result)
	}
	certs, err := ParseCertificateBundle(ci.Content[cmpHeader:])
	if err != nil {
		return nil, fmt.Errorf("pki: CMP answer: %w", err)
	}
	return certs, nil
}
