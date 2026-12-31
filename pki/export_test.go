package pki

import (
	"crypto/x509"
	"encoding/asn1"
	"io"

	"github.com/h0rn3t/uacrypto/dstu4145"
)

// SignContent lets tests sign content types other than data, as a TSA signs TSTInfo.
func SignContent(random io.Reader, contentType asn1.ObjectIdentifier, content []byte, key *dstu4145.PrivateKey, cert *x509.Certificate, opts SignOptions) ([]byte, error) {
	sd, err := signContent(random, contentType, content, key, cert, opts, true)
	if err != nil {
		return nil, err
	}
	return sd.marshal()
}

// ToDER lets tests reach the BER normalization of the parsers.
var ToDER = toDER

// CheckIITForms lets tests reach the BER forms VerifySignedData accepts.
var CheckIITForms = checkIITForms

// The steps of EnvelopedData, for the jkurwa envelope whose IV
// DecryptEnvelopedData rejects.
var (
	EnvelopeKEK     = envelopeKEK
	GOST28147Wrap   = gost28147Wrap
	GOST28147Unwrap = gost28147Unwrap
)

// ParseCMPAnswer lets the fuzzer reach the parser without a server.
var ParseCMPAnswer = parseCMPAnswer

// AppendPKCS8Keys lets tests check that the decrypted key is wiped.
var AppendPKCS8Keys = appendPKCS8Keys

// MarshalIITPrivateKey lets tests compare the PKCS#8 that EncodePFX encrypts
// with what IIT encrypts.
var MarshalIITPrivateKey = marshalIITPrivateKey

// PFXMAC lets tests seal a PKCS#12 file made by hand; the files of OpenSSL
// and Java check it.
var PFXMAC = pfxMAC
