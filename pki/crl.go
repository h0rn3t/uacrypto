package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/h0rn3t/uacrypto/dstu4145"
)

var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// reasonRemoveFromCRL is the CRLReason of a delta CRL entry that releases a
// certificate on hold.
const reasonRemoveFromCRL = 8

// ParseRevocationList parses a DER certificate revocation list that issuer
// signed, the full or delta CRL of a Ukrainian CA (DSTU 4145) or of one with
// an ECDSA or RSA key (CheckCertificateSignature names the algorithms), and checks
// it: the issuer name, the authority key identifier when both have one, the
// cRLSign key usage of issuer when it lists key usages, and the signature. A
// signature that does not verify is ErrInvalidSignature. crypto/x509 parses
// the list; ParseRevocationList does not check its ThisUpdate and NextUpdate.
func ParseRevocationList(der []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return nil, fmt.Errorf("pki: the CRL of %s is not issued by %s", crl.Issuer, issuer.Subject)
	}
	if crl.AuthorityKeyId != nil && issuer.SubjectKeyId != nil && !bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, fmt.Errorf("pki: the CRL of %s is signed by another key of the CA", crl.Issuer)
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, fmt.Errorf("pki: %s may not sign CRLs", issuer.Subject)
	}
	if err := checkSignedBy(crl.Raw, crl.RawTBSRevocationList, issuer); err != nil {
		return nil, err
	}
	return crl, nil
}

// CreateRevocationList issues a CRL as crypto/x509.CreateRevocationList does,
// signed by key with DSTU 4145 and GOST 34.311 (dstu4145le), hashed with the
// DKE of the issuer's key; key must belong to issuer. The template fields are
// those of crypto/x509, which takes the authority key identifier from
// issuer.SubjectKeyId and requires the cRLSign key usage. A delta CRL carries
// the critical delta CRL indicator (2.5.29.27, the number of its base CRL) and
// a full CRL of Ukrainian CAs the freshest CRL extension (2.5.29.46, where the
// delta is), both in ExtraExtensions.
func CreateRevocationList(random io.Reader, template *x509.RevocationList, issuer *x509.Certificate, key *dstu4145.PrivateKey) ([]byte, error) {
	return IssueRevocationList(context.Background(), random, template, issuer, NewDSTUSigner(key), DSTU4145GOST34311)
}

// IssueRevocationList is CreateRevocationList signed by any key with profile:
// a DSTU 4145, ECDSA or RSA key in memory or of a provider. ctx reaches a
// ContextSigner.
func IssueRevocationList(ctx context.Context, random io.Reader, template *x509.RevocationList, issuer *x509.Certificate, signer crypto.Signer, profile SignatureProfile) ([]byte, error) {
	key, err := newSigningKey(signer, profile, issuer.RawSubjectPublicKeyInfo, "issuer")
	if err != nil {
		return nil, err
	}
	// as in CreateCertificate: crypto/x509 builds the TBSCertList for a stand-in key
	standIn, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	tmpl := *template
	tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256
	der, err := x509.CreateRevocationList(rand.Reader, &tmpl, issuer, standIn)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	// TBSCertList: version, signature, issuer, thisUpdate, nextUpdate, …
	return resign(ctx, random, der, 1, nil, key)
}

// RevocationStatus reports whether full, a full CRL, and delta, a delta CRL
// on it or nil, as ParseRevocationList returned them for the issuer of the
// certificate, revoke the certificate with serial number serial, and returns
// the entry that does. An entry of delta takes precedence, and one with the
// reason removeFromCRL releases a certificate that full holds. Of several
// entries for the certificate in one CRL the latest counts. A certificate on
// hold is revoked with the reason certificateHold. Check ThisUpdate and
// NextUpdate of the CRLs against the time you need.
//
// RevocationStatus fails if full is a delta CRL, delta is not one, delta is of
// another CA or key, or its base CRL is newer than full.
func RevocationStatus(serial *big.Int, full, delta *x509.RevocationList) (entry *x509.RevocationListEntry, revoked bool, err error) {
	if _, isDelta, err := deltaBase(full); err != nil || isDelta {
		return nil, false, fmt.Errorf("pki: the full CRL %v is a delta CRL or malformed: %v", full.Number, err)
	}
	if delta != nil {
		base, isDelta, err := deltaBase(delta)
		switch {
		case err != nil:
			return nil, false, err
		case !isDelta:
			return nil, false, fmt.Errorf("pki: CRL %v is not a delta CRL", delta.Number)
		case !bytes.Equal(delta.RawIssuer, full.RawIssuer) || !bytes.Equal(delta.AuthorityKeyId, full.AuthorityKeyId):
			return nil, false, errors.New("pki: the delta CRL is of another CA or key than the full CRL")
		case full.Number == nil || base.Cmp(full.Number) > 0:
			return nil, false, fmt.Errorf("pki: the delta CRL is on CRL %v, newer than the full CRL %v", base, full.Number)
		}
		if e := latestEntry(delta, serial); e != nil {
			return e, e.ReasonCode != reasonRemoveFromCRL, nil
		}
	}
	e := latestEntry(full, serial)
	return e, e != nil, nil
}

// MergeRevocationLists applies delta, a delta CRL, to full, the full CRL it
// extends, and returns the revoked certificates that result: those of full,
// with the entries delta replaces, without the ones it releases
// (removeFromCRL), and the ones it adds after them. Each certificate is there
// once, with the entry RevocationStatus returns for it.
//
// The lists may come from anywhere: MergeRevocationLists checks both as
// ParseRevocationList does, with the signature of issuer, and that they fit
// (RFC 5280, 5.2.4): one key and one scope (issuing distribution point), full
// neither older than the base of delta nor newer than delta, and both in force
// at at, zero for now. Indirect CRLs and critical extensions other than these
// are errors, since an entry could then mean something else.
//
// The entries are copies, and nobody has signed the set of them: to publish it
// as a CRL, issue one with IssueRevocationList.
func MergeRevocationLists(full, delta *x509.RevocationList, issuer *x509.Certificate, at time.Time) ([]x509.RevocationListEntry, error) {
	if full == nil || delta == nil {
		return nil, errors.New("pki: MergeRevocationLists needs a full and a delta CRL")
	}
	if at.IsZero() {
		at = time.Now()
	}
	var scopes [2][]byte
	for i, l := range []**x509.RevocationList{&full, &delta} {
		parsed, err := ParseRevocationList((*l).Raw, issuer) // the fields of the argument may differ from its signed bytes
		if err != nil {
			return nil, err
		}
		*l = parsed
		if at.Before(parsed.ThisUpdate) || !at.Before(parsed.NextUpdate) {
			return nil, fmt.Errorf("pki: CRL %v is in force from %v to %v, not at %v", parsed.Number, parsed.ThisUpdate, parsed.NextUpdate, at)
		}
		if scopes[i], err = crlScope(parsed); err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(scopes[0], scopes[1]) {
		return nil, errors.New("pki: the delta CRL is of another scope than the full CRL")
	}
	// checks the kinds of the lists, their issuer and key, and the base
	if _, _, err := RevocationStatus(new(big.Int), full, delta); err != nil {
		return nil, err
	}
	if delta.Number == nil || full.Number.Cmp(delta.Number) > 0 {
		return nil, fmt.Errorf("pki: the full CRL %v is newer than the delta CRL %v", full.Number, delta.Number)
	}

	changes := latestEntries(delta)
	var out []x509.RevocationListEntry
	add := func(e *x509.RevocationListEntry) {
		c := *e
		c.SerialNumber = new(big.Int).Set(e.SerialNumber)
		c.Raw = bytes.Clone(e.Raw)
		c.Extensions = slices.Clone(e.Extensions)
		c.ExtraExtensions = nil
		out = append(out, c)
	}
	seen := map[string]bool{}
	revoked := latestEntries(full)
	for _, e := range full.RevokedCertificateEntries {
		serial := e.SerialNumber.String()
		if seen[serial] {
			continue
		}
		seen[serial] = true
		switch change := changes[serial]; {
		case change == nil:
			add(revoked[serial])
		case change.ReasonCode != reasonRemoveFromCRL:
			add(change)
		}
	}
	for _, e := range delta.RevokedCertificateEntries {
		serial := e.SerialNumber.String()
		if change := changes[serial]; !seen[serial] && change.ReasonCode != reasonRemoveFromCRL {
			add(change)
		}
		seen[serial] = true
	}
	return out, nil
}

// crlScope returns the issuing distribution point extension of crl, nil when
// it has none, and an error when crl has extensions that change the meaning
// of its entries.
func crlScope(crl *x509.RevocationList) ([]byte, error) {
	var scope []byte
	for _, e := range crl.Extensions {
		switch {
		case e.Id.Equal(oidIssuingDistributionPoint):
			var point struct {
				Name          asn1.RawValue `asn1:"optional,tag:0"`
				UserCerts     bool          `asn1:"optional,tag:1"`
				CACerts       bool          `asn1:"optional,tag:2"`
				Reasons       asn1.RawValue `asn1:"optional,tag:3"`
				Indirect      bool          `asn1:"optional,tag:4"`
				AttributeOnly bool          `asn1:"optional,tag:5"`
			}
			if err := unmarshal(e.Value, &point); err != nil {
				return nil, fmt.Errorf("pki: issuing distribution point of CRL %v: %w", crl.Number, err)
			}
			if point.Indirect {
				return nil, fmt.Errorf("pki: CRL %v is indirect: %w", crl.Number, x509.ErrUnsupportedAlgorithm)
			}
			scope = e.Value
		case e.Critical && !e.Id.Equal(oidDeltaCRLIndicator):
			return nil, fmt.Errorf("pki: CRL %v has the critical extension %v: %w", crl.Number, e.Id, x509.ErrUnsupportedAlgorithm)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, e := range entry.Extensions {
			if e.Critical {
				return nil, fmt.Errorf("pki: the entry %x of CRL %v has the critical extension %v: %w", entry.SerialNumber, crl.Number, e.Id, x509.ErrUnsupportedAlgorithm)
			}
		}
	}
	return scope, nil
}

// latestEntries is latestEntry for every certificate of crl, by the decimal
// serial number.
func latestEntries(crl *x509.RevocationList) map[string]*x509.RevocationListEntry {
	latest := make(map[string]*x509.RevocationListEntry, len(crl.RevokedCertificateEntries))
	for i := range crl.RevokedCertificateEntries {
		e := &crl.RevokedCertificateEntries[i]
		serial := e.SerialNumber.String()
		if old := latest[serial]; old == nil || e.RevocationTime.After(old.RevocationTime) {
			latest[serial] = e
		}
	}
	return latest
}

// deltaBase returns the base CRL number of the delta CRL indicator of crl;
// isDelta is false when crl has none.
func deltaBase(crl *x509.RevocationList) (base *big.Int, isDelta bool, err error) {
	for _, e := range crl.Extensions {
		if e.Id.Equal(oidDeltaCRLIndicator) {
			base = new(big.Int)
			if err := unmarshal(e.Value, &base); err != nil {
				return nil, false, fmt.Errorf("pki: delta CRL indicator: %w", err)
			}
			return base, true, nil
		}
	}
	return nil, false, nil
}

// latestEntry returns the entry of crl for serial with the latest revocation
// time, nil when there is none.
func latestEntry(crl *x509.RevocationList, serial *big.Int) *x509.RevocationListEntry {
	var latest *x509.RevocationListEntry
	for i := range crl.RevokedCertificateEntries {
		e := &crl.RevokedCertificateEntries[i]
		if e.SerialNumber.Cmp(serial) == 0 && (latest == nil || e.RevocationTime.After(latest.RevocationTime)) {
			latest = e
		}
	}
	return latest
}
