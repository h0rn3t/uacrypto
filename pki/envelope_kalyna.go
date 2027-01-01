package pki

import (
	"crypto/cipher"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/kalyna"
)

var (
	// Only the algorithm of an originatorKey; its polynomial basis counterpart is
	// oidDSTU4145Kupyna256.
	oidDSTU4145Kupyna256ONB = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 6, 1, 2}

	oidDHCofactorKupynaKDF = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 7}
	oidDHStandardKupynaKDF = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 3, 8}
	oidKalynaCMSWrap       = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 3, 11}
	oidKalyna256CFB        = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 3, 3, 2}
	kalynaCMSWrapIV        = [32]byte{
		0x69, 0x73, 0x27, 0x1d, 0x6e, 0x61, 0x1d, 0x06, 0x61, 0x67, 0x15, 0x04, 0x6c, 0x65, 0x50, 0x4c,
		0x20, 0x20, 0x00, 0x4f, 0x6d, 0x68, 0x01, 0x1f, 0x65, 0x61, 0x0c, 0x0c, 0x73, 0x73, 0x47, 0x14,
	}
)

const kalynaCMSSize = 32

type kalynaContentParams struct {
	IV []byte
}

// EncryptEnvelopedDataKalyna encrypts data for DSTU 4145 key-agreement
// certificates in the UAPKI EnvelopedData format. It uses an ephemeral key per
// recipient, the cofactor ECDH KDF with Kupyna-256, the CMS Dstu7624Wrap, and
// Kalyna-256/256-CFB. random, normally crypto/rand.Reader, supplies the keys
// and IVs. Callers validate certificate trust. The ciphertext has no MAC.
func EncryptEnvelopedDataKalyna(random io.Reader, content []byte, recipients []*x509.Certificate) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("pki: EnvelopedData without recipients")
	}
	cek, iv := make([]byte, kalynaCMSSize), make([]byte, kalynaCMSSize)
	defer clear(cek)
	if _, err := io.ReadFull(random, cek); err != nil {
		return nil, fmt.Errorf("pki: content key: %w", err)
	}
	if _, err := io.ReadFull(random, iv); err != nil {
		return nil, fmt.Errorf("pki: content IV: %w", err)
	}
	wrap, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidKalynaCMSWrap, Parameters: asn1.NullRawValue})
	if err != nil {
		return nil, err
	}
	ed := envelopedData{Version: 2}
	for _, cert := range recipients {
		if cert == nil || cert.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
			return nil, errors.New("pki: recipient certificate requires keyAgreement")
		}
		ri, err := kalynaRecipient(random, cert, cek, wrap)
		if err != nil {
			return nil, fmt.Errorf("pki: recipient %s: %w", cert.Subject, err)
		}
		ed.RecipientInfos = append(ed.RecipientInfos, ri)
	}

	block, cfb, err := kalynaCMSCFB(cek)
	if err != nil {
		return nil, err
	}
	defer kalyna.Destroy(block)
	encrypted, err := cfb.Encrypt(iv, content)
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(kalynaContentParams{IV: iv})
	if err != nil {
		return nil, err
	}
	eci := &ed.EncryptedContentInfo
	eci.ContentType = oidData
	eci.Algorithm = pkix.AlgorithmIdentifier{Algorithm: oidKalyna256CFB, Parameters: asn1.RawValue{FullBytes: params}}
	eci.EncryptedContent = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: encrypted}
	return ed.marshal()
}

func kalynaRecipient(random io.Reader, cert *x509.Certificate, cek, wrap []byte) (asn1.RawValue, error) {
	pub, err := ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return asn1.RawValue{}, err
	}
	key, err := dstu4145.GenerateKey(pub.Key.Curve(), random)
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("ephemeral key: %w", err)
	}
	defer key.Destroy()
	spki, err := MarshalPublicKey(&PublicKey{Key: key.Public(), DKE: dstu9311.DKE1()})
	if err != nil {
		return asn1.RawValue{}, err
	}
	var originator originatorPublicKey
	if err := unmarshal(spki, &originator); err != nil {
		return asn1.RawValue{}, err
	}
	originatorDER, err := asn1.MarshalWithParams(originator, "tag:1")
	if err != nil {
		return asn1.RawValue{}, err
	}

	kek, err := deriveEnvelopeKEK(key, pub.Key, nil, oidDHCofactorKupynaKDF, oidKalynaCMSWrap)
	if err != nil {
		return asn1.RawValue{}, err
	}
	defer clear(kek)
	iv := make([]byte, kalynaCMSSize)
	if _, err := io.ReadFull(random, iv); err != nil {
		return asn1.RawValue{}, fmt.Errorf("wrap IV: %w", err)
	}
	wrapped, err := wrapKalynaCMS(kek, cek, iv)
	if err != nil {
		return asn1.RawValue{}, err
	}

	kari := keyAgreeRecipientInfo{
		Version:                3,
		Originator:             asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: originatorDER},
		KeyEncryptionAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidDHCofactorKupynaKDF, Parameters: asn1.RawValue{FullBytes: wrap}},
	}
	return kari.marshal(cert, wrapped, false)
}

func kalynaCMSCFB(key []byte) (cipher.Block, *kalyna.CFB, error) {
	if len(key) != kalynaCMSSize {
		return nil, nil, errors.New("pki: Kalyna CMS requires a 256-bit key")
	}
	block, err := kalyna.NewCipher256(key)
	if err != nil {
		return nil, nil, err
	}
	cfb, err := kalyna.NewCFB(block, kalynaCMSSize)
	if err != nil {
		kalyna.Destroy(block)
		return nil, nil, err
	}
	return block, cfb, nil
}

func decryptKalynaContent(der, cek, encrypted []byte) ([]byte, error) {
	var params kalynaContentParams
	if err := unmarshal(der, &params); err != nil {
		return nil, fmt.Errorf("pki: Kalyna content parameters: %w", err)
	}
	block, cfb, err := kalynaCMSCFB(cek)
	if err != nil {
		return nil, err
	}
	defer kalyna.Destroy(block)
	return cfb.Decrypt(params.IV, encrypted)
}

func wrapKalynaCMS(kek, cek, iv []byte) ([]byte, error) {
	block, cfb, err := kalynaCMSCFB(kek)
	if err != nil {
		return nil, err
	}
	defer kalyna.Destroy(block)
	mac, err := kalyna.CMAC(block, cek, kalynaCMSSize)
	if err != nil {
		return nil, err
	}
	defer clear(mac)
	checked := slices.Concat(cek, mac)
	defer clear(checked)
	inner, err := cfb.Encrypt(iv, checked)
	if err != nil {
		return nil, err
	}
	reversed := slices.Concat(iv, inner)
	slices.Reverse(reversed)
	return cfb.Encrypt(kalynaCMSWrapIV[:], reversed)
}

func unwrapKalynaCMS(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) != 3*kalynaCMSSize {
		return nil, fmt.Errorf("pki: Kalyna wrapped key of %d bytes", len(wrapped))
	}
	block, cfb, err := kalynaCMSCFB(kek)
	if err != nil {
		return nil, err
	}
	defer kalyna.Destroy(block)
	reversed, err := cfb.Decrypt(kalynaCMSWrapIV[:], wrapped)
	if err != nil {
		return nil, err
	}
	slices.Reverse(reversed)
	checked, err := cfb.Decrypt(reversed[:kalynaCMSSize], reversed[kalynaCMSSize:])
	if err != nil {
		return nil, err
	}
	defer clear(checked)
	cek, icv := checked[:kalynaCMSSize], checked[kalynaCMSSize:]
	mac, err := kalyna.CMAC(block, cek, kalynaCMSSize)
	if err != nil {
		return nil, err
	}
	defer clear(mac)
	if subtle.ConstantTimeCompare(mac, icv) != 1 {
		return nil, errors.New("pki: the wrapped key does not match its MAC")
	}
	return slices.Clone(cek), nil
}
