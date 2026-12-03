package pki

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// maxPathLength bounds the certificates VerifyCertificate puts in a path;
// Ukrainian paths have two or three.
const maxPathLength = 8

// VerifyOptions are the trusted CAs, the time and the key usage that
// VerifyCertificate checks a certificate against.
type VerifyOptions struct {
	// Roots are the trusted certificates, as a rule all of CACertificates.p7b
	// of the ЦЗО. A path ends at a self-signed one, as in IIT; the others,
	// the CAs of the bundle, are links of a path and never its end.
	Roots []*x509.Certificate

	// Intermediates are other certificates a path may go through, such as
	// those of the signature: ParseCertificateBundle reads them from a .p7s.
	Intermediates []*x509.Certificate

	// Time is when every certificate of the path must be valid: the time of
	// the signature time-stamp. Zero means now.
	Time time.Time

	// KeyUsage are the key usages the certificate must allow, for a signer
	// x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment; zero
	// checks none. A certificate without the key usage extension allows all
	// (RFC 5280, 4.2.1.3).
	KeyUsage x509.KeyUsage
}

// VerifyCertificate builds a path from cert to a self-signed certificate of
// opts.Roots through the other roots and opts.Intermediates, each certificate
// signed with DSTU 4145 by the next, and
// checks it: every certificate of the path is valid at opts.Time, every
// certificate that issues another is a CA (basic constraints with cA, the
// keyCertSign key usage when it lists key usages, a path length within its
// limit), and cert allows opts.KeyUsage. It returns the path, cert first and
// the root last; a self-signed cert among the roots is a path of one. Like
// IIT, it does not trust a CA whose root is not among opts.Roots, even when
// the CA itself is. Check a time-stamp
// the same way: its TimeStamp.Certificate at TimeStamp.Time.
//
// No path to a root is ErrUntrusted, and so is a path with a certificate that
// may not do what it does there; a certificate outside its validity period at
// opts.Time is ErrExpired. Of several paths the first that passes counts, and
// when none passes the error is that of the first. Name constraints,
// certificate policies and unhandled critical extensions are not checked: the
// ЦЗО root of 2020 marks qcStatements critical, which crypto/x509 does not
// handle. Revocation is CheckRevocation's.
func VerifyCertificate(cert *x509.Certificate, opts VerifyOptions) ([]*x509.Certificate, error) {
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}
	var found []*x509.Certificate
	var firstErr error
	walkPaths([]*x509.Certificate{cert}, opts.Roots, slices.Concat(opts.Roots, opts.Intermediates), func(path []*x509.Certificate) bool {
		err := checkPath(path, at, opts.KeyUsage)
		if err == nil {
			found = path
			return false
		}
		firstErr = cmp.Or(firstErr, err)
		return true
	})
	if found != nil {
		return found, nil
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("%w: no path from %s to a trusted root", ErrUntrusted, cert.Subject)
}

// walkPaths calls yield with every path that extends path to a self-signed
// certificate of roots, each certificate signed by the next one taken from
// issuers, depth first, until yield returns false; walkPaths returns false
// then.
func walkPaths(path, roots, issuers []*x509.Certificate, yield func([]*x509.Certificate) bool) bool {
	c := path[len(path)-1]
	if bytes.Equal(c.RawIssuer, c.RawSubject) && slices.ContainsFunc(roots, c.Equal) && CheckCertificateSignature(c, c) == nil {
		return yield(path)
	}
	if len(path) == maxPathLength {
		return true
	}
	for _, issuer := range issuers {
		if !bytes.Equal(issuer.RawSubject, c.RawIssuer) || slices.ContainsFunc(path, issuer.Equal) || CheckCertificateSignature(c, issuer) != nil {
			continue
		}
		if !walkPaths(append(slices.Clip(path), issuer), roots, issuers, yield) {
			return false
		}
	}
	return true
}

// checkPath checks the validity periods at at, the CA constraints and the
// key usage of the first certificate, as VerifyCertificate describes.
func checkPath(path []*x509.Certificate, at time.Time, usage x509.KeyUsage) error {
	if leaf := path[0]; usage != 0 && leaf.KeyUsage != 0 && leaf.KeyUsage&usage != usage {
		return fmt.Errorf("%w: the key usages of %s do not allow %b", ErrUntrusted, leaf.Subject, usage)
	}
	for i, c := range path {
		if at.Before(c.NotBefore) || at.After(c.NotAfter) {
			return fmt.Errorf("%w: %s is valid from %v to %v, not at %v", ErrExpired, c.Subject, c.NotBefore, c.NotAfter, at)
		}
		if i == 0 {
			continue
		}
		switch {
		case !c.BasicConstraintsValid || !c.IsCA:
			return fmt.Errorf("%w: %s issues certificates but is not a CA", ErrUntrusted, c.Subject)
		case c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0:
			return fmt.Errorf("%w: %s may not sign certificates", ErrUntrusted, c.Subject)
		case c.MaxPathLen >= 0 && i-1 > c.MaxPathLen: // crypto/x509 parses no limit as -1
			return fmt.Errorf("%w: %s allows %d intermediate CAs below it, the path has %d", ErrUntrusted, c.Subject, c.MaxPathLen, i-1)
		}
	}
	return nil
}

// RevocationOptions are the time and the sources of status that
// CheckRevocation uses.
type RevocationOptions struct {
	// Time is when the certificate must not have been revoked: the time of
	// the signature time-stamp. Zero means now.
	Time time.Time

	// MaxAge is how long before Time an OCSP response may give a status
	// (its thisUpdate) and still count. Zero means 30 minutes.
	MaxAge time.Duration

	// Responses are OCSP responses at hand, as a rule Signer.OCSP of a
	// CAdES-X Long signature. A response counts when it is about the
	// certificate and verifies again against its issuer in the chain; nil
	// and other responses are skipped.
	Responses []*OCSPResponse

	// OCSP asks about the certificate when no response at hand gives a
	// fresh status for it. Nil never asks.
	OCSP *OCSPClient
}

// CheckRevocation checks that the first certificate of chain, the signer's,
// was not revoked at opts.Time; chain is a path as VerifyCertificate returns
// it, and the second certificate is the issuer. As in IIT, the CAs of the
// path are not asked about: a CAdES-X Long without "full CA data" carries
// the status of the signer alone. A chain of one, a self-signed root, has no
// status to check. The status comes from opts.Responses or, when none of them
// is about the certificate and fresh, from opts.OCSP. A certificate revoked
// after opts.Time does not count: what it signed before stays valid.
//
// A revoked certificate is ErrRevoked. A certificate the responder does not
// know (OCSPUnknown) is ErrUntrusted: its CA does not vouch for it. No status
// is ErrRevocationUnavailable: no response at hand and no OCSP client, a
// responder that fails or answers with a bad response, or a status given
// more than opts.MaxAge before opts.Time.
func CheckRevocation(ctx context.Context, chain []*x509.Certificate, opts RevocationOptions) error {
	if len(chain) == 0 {
		return errors.New("pki: CheckRevocation of an empty chain")
	}
	at := opts.Time
	if at.IsZero() {
		at = time.Now()
	}
	if len(chain) == 1 {
		return nil
	}
	cert, issuer := chain[0], chain[1]
	resp, err := revocationStatus(ctx, cert, issuer, at.Add(-cmp.Or(opts.MaxAge, 30*time.Minute)), opts)
	if err != nil {
		return err
	}
	switch resp.Status {
	case OCSPRevoked:
		if !resp.RevokedAt.After(at) {
			return fmt.Errorf("%w: %s at %v, reason %d", ErrRevoked, cert.Subject, resp.RevokedAt, resp.RevocationReason)
		}
	case OCSPUnknown:
		return fmt.Errorf("%w: the OCSP responder of %s does not know %s", ErrUntrusted, issuer.Subject, cert.Subject)
	case OCSPGood:
	}
	return nil
}

// revocationStatus returns a response about cert issued by issuer with a
// status given no earlier than since: the first of opts.Responses, else one
// opts.OCSP gets.
func revocationStatus(ctx context.Context, cert, issuer *x509.Certificate, since time.Time, opts RevocationOptions) (*OCSPResponse, error) {
	for _, r := range opts.Responses {
		if r == nil || r.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		// a response verified against another issuer with this serial is not about cert
		resp, _, err := parseOCSPResponse(r.Raw, cert.SerialNumber, issuer, []*x509.Certificate{r.Certificate})
		if err == nil && !resp.ThisUpdate.Before(since) {
			return resp, nil
		}
	}
	if opts.OCSP == nil {
		return nil, fmt.Errorf("%w: no OCSP response about %s since %v", ErrRevocationUnavailable, cert.Subject, since)
	}
	resp, err := opts.OCSP.Check(ctx, cert, issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrRevocationUnavailable, cert.Subject, err)
	}
	if resp.ThisUpdate.Before(since) {
		return nil, fmt.Errorf("%w: the OCSP responder gives the status of %s at %v, before %v", ErrRevocationUnavailable, cert.Subject, resp.ThisUpdate, since)
	}
	return resp, nil
}
