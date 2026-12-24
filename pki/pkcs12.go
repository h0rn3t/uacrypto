package pki

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/bits"
	"slices"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/gost34311"
)

// ErrIncorrectPassword is returned when a key or a PFX does not open with the
// password: its MAC does not match, or what it decrypts to is not DER.
var ErrIncorrectPassword = errors.New("pki: incorrect password")

// ErrNoKeyAgreementKey is returned by ParsePKCS8KeyAgreementKey for a key
// without the key agreement key of IIT.
var ErrNoKeyAgreementKey = errors.New("pki: no key agreement key in the PKCS#8 key")

// maxIterations bounds the iteration counts read from a file, each and all
// together, so that a crafted one cannot keep the CPU busy for hours; IIT
// writes 10000.
const maxIterations = 1 << 24

// kdfBudget is what is left of maxIterations for one file.
type kdfBudget int

func (b *kdfBudget) take(iterations int) error {
	if iterations < 1 || iterations > int(*b) {
		return fmt.Errorf("pki: key derivation with %d iterations", iterations)
	}
	*b -= kdfBudget(iterations)
	return nil
}

// hmacOIDs are the PRFs of PBKDF2 besides HMAC GOST 34.311 (RFC 8018, B.1.2).
var hmacOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA224: {1, 2, 840, 113549, 2, 8},
	crypto.SHA256: {1, 2, 840, 113549, 2, 9},
	crypto.SHA384: {1, 2, 840, 113549, 2, 10},
	crypto.SHA512: {1, 2, 840, 113549, 2, 11},
}

// macOIDs are the digests of a PKCS#12 MAC besides GOST 34.311.
var macOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA224: {2, 16, 840, 1, 101, 3, 4, 2, 4},
	crypto.SHA256: oidSHA256,
	crypto.SHA384: oidSHA384,
	crypto.SHA512: oidSHA512,
}

// kdfHash returns the hash function that alg names in oids, or GOST 34.311
// for gost.
func kdfHash(alg pkix.AlgorithmIdentifier, oids map[crypto.Hash]asn1.ObjectIdentifier, gost asn1.ObjectIdentifier) (crypto.Hash, error) {
	if alg.Algorithm.Equal(gost) {
		return 0, nil
	}
	for h, oid := range oids {
		if alg.Algorithm.Equal(oid) && noParameters(alg) {
			return h, nil
		}
	}
	return 0, fmt.Errorf("pki: key derivation with %v: %w", alg.Algorithm, x509.ErrUnsupportedAlgorithm)
}

// newKDFHash returns the constructor of h, 0 for GOST 34.311.
func newKDFHash(h crypto.Hash) func() hash.Hash {
	if h == 0 {
		return gost34311.New
	}
	return h.New
}

var (
	oidPBES2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACGOST34311 = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 2}
	oidAES256CBC     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidGOST28147OFB  = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 1, 2}
	oidGOST28147CFB  = asn1.ObjectIdentifier{1, 2, 804, 2, 1, 1, 1, 1, 1, 1, 3}

	// The second key IIT stores in the attributes of a PKCS#8 key, and its curve.
	oidIITKeyAgreementKey   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 19398, 1, 1, 2, 3}
	oidIITKeyAgreementCurve = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 19398, 1, 1, 2, 2}

	oidEncryptedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidShroudedKeyBag     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509CertificateBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidLocalKeyID         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
)

type pbes2Params struct {
	KDF struct {
		Algorithm asn1.ObjectIdentifier
		Params    struct {
			Salt       []byte
			Iterations int
			KeyLength  int `asn1:"optional"`
			PRF        pkix.AlgorithmIdentifier
		}
	}
	Scheme struct {
		Algorithm asn1.ObjectIdentifier
		Params    asn1.RawValue // gost28147Params, or the IV of AES in an OCTET STRING
	}
}

// gost28147Params are the parameters of GOST 28147-89 in CFB and in gamma
// mode, in PBES2 and in the content of EnvelopedData.
type gost28147Params struct {
	IV  []byte
	DKE []byte `asn1:"optional"`
}

// gost28147Decrypt decrypts data with key in mode, CFB or
// gamma, with params: the DKE of params, ДКЕ №1 when they omit it.
func gost28147Decrypt(mode asn1.ObjectIdentifier, params gost28147Params, key, data []byte) ([]byte, error) {
	sbox := dstu9311.DKE1()
	if params.DKE != nil {
		var err error
		if sbox, err = dstu9311.UnpackDKE(params.DKE); err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
	}
	if len(params.IV) != dstu9311.BlockSize {
		return nil, fmt.Errorf("pki: GOST 28147-89 IV of %d bytes", len(params.IV))
	}
	block, err := dstu9311.NewCipher(key, sbox)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	defer dstu9311.Destroy(block)
	var stream cipher.Stream
	switch {
	case mode.Equal(oidGOST28147CFB):
		stream = cipher.NewCFBDecrypter(block, params.IV) //nolint:staticcheck // SA1019: the mode Ukrainian key files and envelopes use
	case mode.Equal(oidGOST28147OFB):
		if stream, err = dstu9311.NewCTR(block, params.IV); err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
	default:
		return nil, fmt.Errorf("pki: encryption scheme %v: %w", mode, x509.ErrUnsupportedAlgorithm)
	}
	plain := make([]byte, len(data))
	stream.XORKeyStream(plain, data)
	return plain, nil
}

type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

// DecryptPKCS8PrivateKey decrypts an EncryptedPrivateKeyInfo in DER as IIT,
// cryptonite and jkurwa write it, and returns the PKCS#8 key inside for
// ParsePKCS8PrivateKey: PBES2 with PBKDF2 on HMAC GOST 34.311 over the
// password in UTF-8, and GOST 28147-89 in CFB or in gamma mode with the DKE
// of its parameters, ДКЕ №1 when they omit it. It also reads what
// EncryptPKCS8PrivateKeyAES and OpenSSL write: AES-256-CBC under PBKDF2 on
// HMAC with SHA-224, SHA-256, SHA-384 or SHA-512. A password that decrypts the
// key to something other than DER is an error wrapping ErrIncorrectPassword.
//
// The format has no MAC: a changed file can decrypt to another key. Keys in
// PKCS#12 are protected from that.
func DecryptPKCS8PrivateKey(der []byte, password string) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if err := unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("pki: EncryptedPrivateKeyInfo: %w", err)
	}
	budget := kdfBudget(maxIterations)
	return decryptPBES2(info.Algorithm, info.Data, password, &budget)
}

func decryptPBES2(alg pkix.AlgorithmIdentifier, data []byte, password string, budget *kdfBudget) ([]byte, error) {
	if !alg.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("pki: encryption %v: %w", alg.Algorithm, x509.ErrUnsupportedAlgorithm)
	}
	var params pbes2Params
	if err := unmarshal(alg.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("pki: PBES2 parameters: %w", err)
	}
	kdf := params.KDF
	if !kdf.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("pki: key derivation %v: %w", kdf.Algorithm, x509.ErrUnsupportedAlgorithm)
	}
	prf, err := kdfHash(kdf.Params.PRF, hmacOIDs, oidHMACGOST34311)
	if err != nil {
		return nil, err
	}
	// both ciphers take 32 bytes; the parameters are checked before the work
	var gost gost28147Params
	var iv []byte
	aesCBC := params.Scheme.Algorithm.Equal(oidAES256CBC)
	switch {
	case aesCBC:
		if err := unmarshal(params.Scheme.Params.FullBytes, &iv); err != nil {
			return nil, fmt.Errorf("pki: AES IV: %w", err)
		}
		if len(iv) != aes.BlockSize {
			return nil, fmt.Errorf("pki: AES IV of %d bytes", len(iv))
		}
		if kdf.Params.KeyLength != 0 && kdf.Params.KeyLength != 32 {
			return nil, fmt.Errorf("pki: AES-256 key of %d bytes", kdf.Params.KeyLength)
		}
		if len(data) == 0 || len(data)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("pki: AES-CBC data of %d bytes", len(data))
		}
	default:
		if err := unmarshal(params.Scheme.Params.FullBytes, &gost); err != nil {
			return nil, fmt.Errorf("pki: encryption scheme %v: %w", params.Scheme.Algorithm, errors.Join(err, x509.ErrUnsupportedAlgorithm))
		}
	}
	if err := budget.take(kdf.Params.Iterations); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(newKDFHash(prf), password, kdf.Params.Salt, kdf.Params.Iterations, dstu9311.KeySize)
	if err != nil {
		return nil, fmt.Errorf("pki: PBKDF2: %w", err)
	}
	defer clear(key)
	var plain []byte
	if aesCBC {
		plain, err = decryptAESCBC(key, iv, data)
	} else {
		plain, err = gost28147Decrypt(params.Scheme.Algorithm, gost, key, data)
	}
	if err != nil {
		return nil, err
	}
	var v asn1.RawValue
	if unmarshal(plain, &v) != nil || v.Tag != asn1.TagSequence {
		clear(plain)
		return nil, ErrIncorrectPassword
	}
	return plain, nil
}

// decryptAESCBC decrypts data, whole blocks, and takes the padding of
// RFC 8018, 6.1.1 off. Bad padding is ErrIncorrectPassword, the same error as
// for a plaintext that is not DER.
func decryptAESCBC(key, iv, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	n := int(plain[len(plain)-1])
	if n < 1 || n > aes.BlockSize || !bytes.Equal(plain[len(plain)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		clear(plain)
		return nil, ErrIncorrectPassword
	}
	return plain[:len(plain)-n], nil
}

// EncryptPKCS8PrivateKeyAES encrypts a PKCS#8 key in DER for OpenSSL, Java
// and DecryptPKCS8PrivateKey: PBES2 with AES-256-CBC under PBKDF2 on HMAC with
// hash, crypto.SHA224, SHA256, SHA384 or SHA512, in iterations rounds. It
// reads the 16-byte salt and then the IV from random, normally
// crypto/rand.Reader. The format does not protect the key from change.
func EncryptPKCS8PrivateKeyAES(random io.Reader, pkcs8 []byte, password string, hash crypto.Hash, iterations int) ([]byte, error) {
	if hmacOIDs[hash] == nil {
		return nil, fmt.Errorf("pki: PBKDF2 with hash %d: %w", hash, x509.ErrUnsupportedAlgorithm)
	}
	return encryptPKCS8(random, pkcs8, password, hash, iterations)
}

// encryptPKCS8 encrypts with AES under hash or, when it is 0, as
// EncryptPKCS8PrivateKey does.
func encryptPKCS8(random io.Reader, der []byte, password string, hash crypto.Hash, iterations int) ([]byte, error) {
	if hash == 0 {
		return EncryptPKCS8PrivateKey(random, der, password, iterations)
	}
	if iterations < 1 || iterations > maxIterations {
		return nil, fmt.Errorf("pki: PBKDF2 with %d iterations", iterations)
	}
	var params pbes2Params
	params.KDF.Algorithm = oidPBKDF2
	params.KDF.Params.Salt = make([]byte, 16)
	params.KDF.Params.Iterations = iterations
	params.KDF.Params.PRF = pkix.AlgorithmIdentifier{Algorithm: hmacOIDs[hash], Parameters: asn1.NullRawValue}
	params.Scheme.Algorithm = oidAES256CBC
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(random, params.KDF.Params.Salt); err != nil {
		return nil, fmt.Errorf("pki: salt: %w", err)
	}
	if _, err := io.ReadFull(random, iv); err != nil {
		return nil, fmt.Errorf("pki: IV: %w", err)
	}
	params.Scheme.Params = asn1.RawValue{Tag: asn1.TagOctetString, Bytes: iv}
	key, err := pbkdf2.Key(hash.New, password, params.KDF.Params.Salt, iterations, 32)
	if err != nil {
		return nil, fmt.Errorf("pki: PBKDF2: %w", err)
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	pad := aes.BlockSize - len(der)%aes.BlockSize
	data := slices.Concat(der, bytes.Repeat([]byte{byte(pad)}, pad))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	return marshalPBES2(params, data)
}

// marshalPBES2 returns the EncryptedPrivateKeyInfo of data.
func marshalPBES2(params pbes2Params, data []byte) ([]byte, error) {
	der, err := asn1.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("pki: PBES2 parameters: %w", err)
	}
	return asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: der}},
		Data:      data,
	})
}

// EncryptPKCS8PrivateKey encrypts a PKCS#8 key in DER as IIT and cryptonite
// do and DecryptPKCS8PrivateKey reads: PBES2 with PBKDF2 on HMAC GOST 34.311
// in iterations rounds over a 32-byte salt, and GOST 28147-89 in CFB with
// ДКЕ №1 and an 8-byte IV. It reads the salt and then the IV from random.
// IIT uses 10000 iterations.
func EncryptPKCS8PrivateKey(random io.Reader, pkcs8 []byte, password string, iterations int) ([]byte, error) {
	if iterations < 1 || iterations > maxIterations {
		return nil, fmt.Errorf("pki: PBKDF2 with %d iterations", iterations)
	}
	var params pbes2Params
	params.KDF.Algorithm = oidPBKDF2
	params.KDF.Params.Salt = make([]byte, 32)
	params.KDF.Params.Iterations = iterations
	params.KDF.Params.PRF = pkix.AlgorithmIdentifier{Algorithm: oidHMACGOST34311, Parameters: asn1.NullRawValue}
	params.Scheme.Algorithm = oidGOST28147CFB
	scheme := gost28147Params{IV: make([]byte, dstu9311.BlockSize), DKE: dstu9311.PackDKE(dstu9311.DKE1())}
	if _, err := io.ReadFull(random, params.KDF.Params.Salt); err != nil {
		return nil, fmt.Errorf("pki: salt: %w", err)
	}
	if _, err := io.ReadFull(random, scheme.IV); err != nil {
		return nil, fmt.Errorf("pki: IV: %w", err)
	}

	key, err := pbkdf2.Key(gost34311.New, password, params.KDF.Params.Salt, iterations, dstu9311.KeySize)
	if err != nil {
		return nil, fmt.Errorf("pki: PBKDF2: %w", err)
	}
	block, err := dstu9311.NewCipher(key, dstu9311.DKE1())
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	data := make([]byte, len(pkcs8))
	cipher.NewCFBEncrypter(block, scheme.IV).XORKeyStream(data, pkcs8) //nolint:staticcheck // SA1019: the mode the key files use
	dstu9311.Destroy(block)

	rawScheme, err := asn1.Marshal(scheme)
	if err != nil {
		return nil, fmt.Errorf("pki: GOST 28147-89 parameters: %w", err)
	}
	params.Scheme.Params = asn1.RawValue{FullBytes: rawScheme}
	return marshalPBES2(params, data)
}

// ParsePKCS8KeyAgreementKey returns the second key that IIT keeps in the
// attributes of a PKCS#8 key for key agreement, the key that opens
// envelopes: its d with every bit reversed in the BIT STRING of attribute
// 1.3.6.1.4.1.19398.1.1.2.3, and its curve in the DSTU4145Params of
// attribute 1.3.6.1.4.1.19398.1.1.2.2. A key without it is an error
// wrapping ErrNoKeyAgreementKey.
func ParsePKCS8KeyAgreementKey(der []byte) (*dstu4145.PrivateKey, error) {
	var pkcs8 struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes []struct {
			Type   asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		} `asn1:"optional,tag:0,set"`
	}
	if err := unmarshal(der, &pkcs8); err != nil {
		return nil, fmt.Errorf("pki: PKCS#8: %w", err)
	}
	var keyBits, curveParams []byte
	for _, a := range pkcs8.Attributes {
		if len(a.Values) != 1 {
			continue
		}
		switch {
		case a.Type.Equal(oidIITKeyAgreementKey):
			var bs asn1.BitString
			if err := unmarshal(a.Values[0].FullBytes, &bs); err != nil {
				return nil, fmt.Errorf("pki: key agreement key: %w", err)
			}
			keyBits = bs.Bytes
		case a.Type.Equal(oidIITKeyAgreementCurve):
			curveParams = a.Values[0].FullBytes
		}
	}
	if keyBits == nil {
		return nil, ErrNoKeyAgreementKey
	}
	if curveParams == nil {
		return nil, errors.New("pki: the key agreement key has no curve")
	}
	var params struct {
		Curve asn1.RawValue
		DKE   []byte `asn1:"optional"`
	}
	if err := unmarshal(curveParams, &params); err != nil {
		return nil, fmt.Errorf("pki: key agreement key parameters: %w", err)
	}
	_, onb, _ := dstuKeyAlgorithm(pkcs8.Algorithm.Algorithm)
	curve, err := parseCurve(params.Curve.FullBytes, true, onb)
	if err != nil {
		return nil, err
	}
	// Reversing every bit of little-endian d leaves it big-endian with the
	// bits of each byte reversed.
	d := make([]byte, len(keyBits))
	for i, b := range keyBits {
		d[i] = bits.Reverse8(b)
	}
	key, err := dstu4145.NewPrivateKey(curve, d)
	clear(d)
	if err != nil {
		return nil, fmt.Errorf("pki: key agreement key: %w", err)
	}
	return key, nil
}

// A PFX is what a PKCS#12 file (.pfx, .p12) holds: the private keys and
// certificates of its owner. DecodeIITKey6 and DecodeJKS return what the key
// files of IIT and of Java hold in a PFX too.
type PFX struct {
	Keys         []*dstu4145.PrivateKey
	Certificates []*x509.Certificate
}

// pfxBag is a bag of a PKCS#12 file: a private key, an X.509 certificate or,
// with neither, a bag of another kind.
type pfxBag struct {
	id         asn1.ObjectIdentifier
	pkcs8      []byte
	plainKey   bool // pkcs8 came from a KeyBag
	cert       *x509.Certificate
	attributes asn1.RawValue
}

type pfxContainer struct {
	Version  int
	AuthSafe struct {
		ContentType asn1.ObjectIdentifier
		Content     []byte `asn1:"explicit,tag:0"`
	}
	MacData struct {
		Mac struct {
			Algorithm pkix.AlgorithmIdentifier
			Digest    []byte
		}
		Salt       []byte
		Iterations int `asn1:"optional,default:1"`
	} `asn1:"optional"`
}

// DecodePFX opens a PKCS#12 file in DER or BER as IIT and cryptonite write
// it: a MAC on HMAC GOST 34.311, keys in PKCS#8 encrypted as
// DecryptPKCS8PrivateKey reads, and X.509 certificates, in the clear or
// encrypted the same way. A MAC on SHA-224, SHA-256, SHA-384 or SHA-512 is
// read too. Keys come in the order of the file, the key
// agreement key of a PKCS#8 key right after it; other bags are skipped. A
// MAC that does not match is an error wrapping ErrIncorrectPassword. A key
// other than DSTU 4145 is an error: DecodePKCS12 reads those, and keeps the
// names of the keys and their certificates.
func DecodePFX(data []byte, password string) (*PFX, error) {
	bags, err := openPFX(data, password, false)
	if err != nil {
		return nil, err
	}
	out := new(PFX)
	for i, b := range bags {
		switch {
		case b.pkcs8 != nil && !b.plainKey:
			if out.Keys, err = appendPKCS8Keys(out.Keys, b.pkcs8); err != nil {
				for _, rest := range bags[i:] {
					clear(rest.pkcs8)
				}
				return nil, err
			}
		case b.cert != nil:
			out.Certificates = append(out.Certificates, b.cert)
		}
	}
	return out, nil
}

// openPFX checks the MAC of a PKCS#12 file and returns its bags with the keys
// decrypted. needMAC makes a file without a MAC an error.
func openPFX(data []byte, password string, needMAC bool) ([]pfxBag, error) {
	der, err := toDER(data)
	if err != nil {
		return nil, err
	}
	var pfx pfxContainer
	if err := unmarshal(der, &pfx); err != nil {
		return nil, fmt.Errorf("pki: PFX: %w", err)
	}
	if !pfx.AuthSafe.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("pki: PFX content %v, want data", pfx.AuthSafe.ContentType)
	}
	budget := kdfBudget(maxIterations)
	authSafe := pfx.AuthSafe.Content
	if mac := pfx.MacData; mac.Mac.Algorithm.Algorithm != nil {
		macHash, err := kdfHash(mac.Mac.Algorithm, macOIDs, oidGOST34311)
		if err != nil {
			return nil, fmt.Errorf("pki: PFX MAC: %w", err)
		}
		if err := budget.take(mac.Iterations); err != nil {
			return nil, fmt.Errorf("pki: PFX MAC: %w", err)
		}
		if !hmac.Equal(pfxMAC(macHash, password, mac.Salt, mac.Iterations, authSafe), mac.Mac.Digest) {
			return nil, ErrIncorrectPassword
		}
	} else if needMAC {
		return nil, errors.New("pki: PKCS#12 file without a MAC")
	}

	var contents []struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if err := unmarshal(authSafe, &contents); err != nil {
		return nil, fmt.Errorf("pki: AuthenticatedSafe: %w", err)
	}
	var bags []pfxBag
	fail := func(err error) ([]pfxBag, error) {
		for _, b := range bags {
			clear(b.pkcs8)
		}
		return nil, err
	}
	for _, c := range contents {
		var safe []byte
		switch {
		case c.ContentType.Equal(oidData):
			if err := unmarshal(c.Content.Bytes, &safe); err != nil {
				return fail(fmt.Errorf("pki: SafeContents: %w", err))
			}
		case c.ContentType.Equal(oidEncryptedData):
			var ed struct {
				Version int
				Info    struct {
					ContentType asn1.ObjectIdentifier
					Algorithm   pkix.AlgorithmIdentifier
					Content     []byte `asn1:"optional,tag:0"`
				}
			}
			if err := unmarshal(c.Content.Bytes, &ed); err != nil {
				return fail(fmt.Errorf("pki: EncryptedData: %w", err))
			}
			if safe, err = decryptPBES2(ed.Info.Algorithm, ed.Info.Content, password, &budget); err != nil {
				return fail(err)
			}
		default:
			return fail(fmt.Errorf("pki: PFX content %v: %w", c.ContentType, x509.ErrUnsupportedAlgorithm))
		}
		if bags, err = appendBags(bags, safe, password, &budget); err != nil {
			return fail(err)
		}
	}
	return bags, nil
}

// appendBags appends the bags of SafeContents in DER to out.
func appendBags(out []pfxBag, der []byte, password string, budget *kdfBudget) ([]pfxBag, error) {
	var bags []struct {
		ID         asn1.ObjectIdentifier
		Value      asn1.RawValue `asn1:"explicit,tag:0"`
		Attributes asn1.RawValue `asn1:"optional,set"`
	}
	if err := unmarshal(der, &bags); err != nil {
		return out, fmt.Errorf("pki: SafeContents: %w", err)
	}
	for _, bag := range bags {
		b := pfxBag{id: bag.ID, attributes: bag.Attributes}
		switch {
		case bag.ID.Equal(oidShroudedKeyBag):
			var info encryptedPrivateKeyInfo
			if err := unmarshal(bag.Value.Bytes, &info); err != nil {
				return out, fmt.Errorf("pki: EncryptedPrivateKeyInfo: %w", err)
			}
			var err error
			if b.pkcs8, err = decryptPBES2(info.Algorithm, info.Data, password, budget); err != nil {
				return out, err
			}
		case bag.ID.Equal(oidKeyBag):
			b.pkcs8, b.plainKey = slices.Clone(bag.Value.Bytes), true
		case bag.ID.Equal(oidCertBag):
			var cb struct {
				ID    asn1.ObjectIdentifier
				Value []byte `asn1:"explicit,tag:0"`
			}
			if err := unmarshal(bag.Value.Bytes, &cb); err != nil {
				return out, fmt.Errorf("pki: CertBag: %w", err)
			}
			if !cb.ID.Equal(oidX509CertificateBag) {
				break
			}
			var err error
			if b.cert, err = x509.ParseCertificate(cb.Value); err != nil {
				return out, fmt.Errorf("pki: PFX certificate: %w", err)
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// pfxMAC returns the MAC of a PKCS#12 file over authSafe: HMAC under h, 0 for
// GOST 34.311, with the key of RFC 7292, appendix B, for ID 3 from the
// password in UTF-16 big-endian with two zero bytes at the end. The key is
// one hash long, so the first block of the derivation is all of it.
func pfxMAC(h crypto.Hash, password string, salt []byte, iterations int, authSafe []byte) []byte {
	newHash := newKDFHash(h)
	d := newHash()
	blockSize := d.BlockSize()
	pass := append(jksPassword(password), 0, 0)
	defer clear(pass)
	// fill repeats b up to a whole number of blocks
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		out := make([]byte, (len(b)+blockSize-1)/blockSize*blockSize)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	d.Write(bytes.Repeat([]byte{3}, blockSize))
	d.Write(fill(salt))
	d.Write(fill(pass))
	key := d.Sum(nil)
	for range iterations - 1 {
		d.Reset()
		d.Write(key)
		key = d.Sum(key[:0])
	}
	mac := hmac.New(newHash, key)
	clear(key)
	mac.Write(authSafe)
	return mac.Sum(nil)
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue
	Attributes []attribute `asn1:"optional,set"`
}

// explicit0 wraps der in [0] EXPLICIT.
func explicit0(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

func marshalCertBag(cert *x509.Certificate) ([]byte, error) {
	cb, err := asn1.Marshal(struct {
		ID    asn1.ObjectIdentifier
		Value []byte `asn1:"explicit,tag:0"`
	}{oidX509CertificateBag, cert.Raw})
	if err != nil {
		return nil, fmt.Errorf("pki: CertBag: %w", err)
	}
	return cb, nil
}

// iitLocalKeyID is the localKeyID IIT marks a key with, the GOST 34.311 hash
// of the key's BIT STRING, which is also the SKI of its certificate.
func iitLocalKeyID(pub *dstu4145.PublicKey) ([]byte, error) {
	le := pub.Bytes()
	slices.Reverse(le)
	point, err := asn1.Marshal(le)
	if err != nil {
		return nil, fmt.Errorf("pki: public key: %w", err)
	}
	sum := gost34311.Sum(point)
	return sum[:], nil
}

// check checks p for a file whose keys and encrypted certificates take
// encryptions derivations besides the one of the MAC: openPFX bounds the
// iterations of all of them together.
func (p PKCS12Protection) check(encryptions int) error {
	if p.Iterations < 1 || p.Iterations > maxIterations/(encryptions+1) {
		return fmt.Errorf("pki: PFX with %d iterations for the MAC and each of %d encryptions, more than %d in all", p.Iterations, encryptions, maxIterations)
	}
	if p.Hash != 0 && hmacOIDs[p.Hash] == nil || p.MACHash != 0 && macOIDs[p.MACHash] == nil {
		return fmt.Errorf("pki: PFX with hashes %d and %d: %w", p.Hash, p.MACHash, x509.ErrUnsupportedAlgorithm)
	}
	return nil
}

// sealPFX returns the PKCS#12 file with a SafeContents for each of plain and
// one encrypted under p for encrypted, unless it is empty, and the MAC of p.
func sealPFX(random io.Reader, plain [][]safeBag, encrypted []safeBag, password string, p PKCS12Protection) ([]byte, error) {
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}
	var contents []contentInfo
	for _, bags := range plain {
		safe, err := asn1.Marshal(bags)
		if err != nil {
			return nil, fmt.Errorf("pki: SafeContents: %w", err)
		}
		octets, err := asn1.Marshal(safe)
		if err != nil {
			return nil, fmt.Errorf("pki: SafeContents: %w", err)
		}
		contents = append(contents, contentInfo{oidData, explicit0(octets)})
	}
	if len(encrypted) != 0 {
		safe, err := asn1.Marshal(encrypted)
		if err != nil {
			return nil, fmt.Errorf("pki: SafeContents: %w", err)
		}
		der, err := encryptPKCS8(random, safe, password, p.Hash, p.Iterations)
		if err != nil {
			return nil, err
		}
		var info encryptedPrivateKeyInfo
		if err := unmarshal(der, &info); err != nil {
			return nil, fmt.Errorf("pki: SafeContents: %w", err)
		}
		type encryptedContentInfo struct {
			ContentType asn1.ObjectIdentifier
			Algorithm   pkix.AlgorithmIdentifier
			Content     []byte `asn1:"tag:0"`
		}
		ed, err := asn1.Marshal(struct {
			Version int
			Info    encryptedContentInfo
		}{0, encryptedContentInfo{oidData, info.Algorithm, info.Data}})
		if err != nil {
			return nil, fmt.Errorf("pki: EncryptedData: %w", err)
		}
		contents = append(contents, contentInfo{oidEncryptedData, explicit0(ed)})
	}
	authSafe, err := asn1.Marshal(contents)
	if err != nil {
		return nil, fmt.Errorf("pki: AuthenticatedSafe: %w", err)
	}

	var pfx pfxContainer
	pfx.Version = 3
	pfx.AuthSafe.ContentType = oidData
	pfx.AuthSafe.Content = authSafe
	pfx.MacData.Salt = make([]byte, 32)
	if _, err := io.ReadFull(random, pfx.MacData.Salt); err != nil {
		return nil, fmt.Errorf("pki: MAC salt: %w", err)
	}
	pfx.MacData.Iterations = p.Iterations
	macAlg := oidGOST34311
	if p.MACHash != 0 {
		macAlg = macOIDs[p.MACHash]
	}
	pfx.MacData.Mac.Algorithm = pkix.AlgorithmIdentifier{Algorithm: macAlg, Parameters: asn1.NullRawValue}
	pfx.MacData.Mac.Digest = pfxMAC(p.MACHash, password, pfx.MacData.Salt, p.Iterations, authSafe)
	return asn1.Marshal(pfx)
}

// EncodePFX writes p as a PKCS#12 file that DecodePFX and cryptonite read:
// each key in PKCS#8 as IIT writes it (dstu4145le with the explicit
// parameters of the curve and ДКЕ №1, d little-endian), encrypted by
// EncryptPKCS8PrivateKey, the certificates in the clear, and a MAC on HMAC
// GOST 34.311 over a 32-byte salt. Like IIT, it marks each key and the
// certificate of a key with localKeyID, the SKI of the key; friendlyName is
// not written. The MAC and each key take iterations rounds, at most 2^24 in
// all; IIT uses 10000. EncodePKCS12 writes names, chains and other keys and profiles, and
// ChangePKCS12Password changes the password without losing any of them.
func EncodePFX(random io.Reader, p *PFX, password string, iterations int) ([]byte, error) {
	protection := PKCS12Protection{Iterations: iterations}
	if err := protection.check(len(p.Keys)); err != nil {
		return nil, err
	}
	localKeyID := func(pub *dstu4145.PublicKey) ([]attribute, error) {
		id, err := iitLocalKeyID(pub)
		if err != nil {
			return nil, err
		}
		b := storeBag{localKeyID: id}
		return b.safeAttributes()
	}
	var bags []safeBag
	for _, key := range p.Keys {
		pkcs8, err := marshalIITPrivateKey(key)
		if err != nil {
			return nil, err
		}
		encrypted, err := EncryptPKCS8PrivateKey(random, pkcs8, password, iterations)
		clear(pkcs8)
		if err != nil {
			return nil, err
		}
		attrs, err := localKeyID(key.Public())
		if err != nil {
			return nil, err
		}
		bags = append(bags, safeBag{oidShroudedKeyBag, explicit0(encrypted), attrs})
	}
	for _, cert := range p.Certificates {
		cb, err := marshalCertBag(cert)
		if err != nil {
			return nil, err
		}
		var attrs []attribute
		if key, err := p.KeyFor(cert); err == nil {
			if attrs, err = localKeyID(key.Public()); err != nil {
				return nil, err
			}
		}
		bags = append(bags, safeBag{oidCertBag, explicit0(cb), attrs})
	}
	return sealPFX(random, [][]safeBag{bags}, nil, password, protection)
}

// marshalIITPrivateKey returns key in PKCS#8 as IIT writes it: dstu4145le
// with DSTU4145Params of the explicit curve parameters and ДКЕ №1, and d
// itself little-endian.
func marshalIITPrivateKey(key *dstu4145.PrivateKey) ([]byte, error) {
	curve, err := marshalCurve(key.Public().Curve())
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(struct {
		Curve asn1.RawValue
		DKE   []byte
	}{asn1.RawValue{FullBytes: curve}, dstu9311.PackDKE(dstu9311.DKE1())})
	if err != nil {
		return nil, fmt.Errorf("pki: DSTU 4145 parameters: %w", err)
	}
	d := key.Bytes()
	defer clear(d)
	slices.Reverse(d)
	return asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: dstuKeyOID(key.Public().Curve(), true), Parameters: asn1.RawValue{FullBytes: params}}, d})
}

// KeyFor returns the key of p whose public key cert certifies.
func (p *PFX) KeyFor(cert *x509.Certificate) (*dstu4145.PrivateKey, error) {
	pub, err := ParsePublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	for _, key := range p.Keys {
		if bytes.Equal(key.Public().Bytes(), pub.Key.Bytes()) {
			return key, nil
		}
	}
	return nil, errors.New("pki: no key in the PFX for the certificate")
}
