package pki

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: the JKS key protector and store digest are SHA-1
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/h0rn3t/uacrypto/dstu4145"
	"github.com/h0rn3t/uacrypto/dstu9311"
	"github.com/h0rn3t/uacrypto/gost34311"
)

var (
	// The key store of IIT before PBES2, in Key-6.dat.
	oidIITStore = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 19398, 1, 1, 1, 2}
	// The key protector of Sun JKS.
	oidJKSKeyProtector = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 42, 2, 17, 1, 1}
)

var errJKSShort = errors.New("pki: JKS key store cut short")

// DecodeIITKey6 opens Key-6.dat, the key file of IIT «Користувач ЦСК», and
// returns its key, followed by the key agreement key IIT may add to it, as
// DecodePFX returns them. The file holds one PKCS#8 key in one of two forms,
// as jkurwa reads it:
//
//   - EncryptedPrivateKeyInfo, as DecryptPKCS8PrivateKey reads it;
//   - the older store of IIT (1.3.6.1.4.1.19398.1.1.1.2): the key in
//     GOST 28147-89 ECB with ДКЕ №1 under GOST 34.311 applied 10000 times to
//     the password in UTF-8, the tail of its last block kept apart.
//
// The 4-byte check value of the older store is not verified, as jkurwa does
// not verify it. A password that decrypts the key to something other than
// DER is an error wrapping ErrIncorrectPassword.
func DecodeIITKey6(data []byte, password string) (*PFX, error) {
	der, err := toDER(data)
	if err != nil {
		return nil, err
	}
	var store struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Data []byte
	}
	if err := unmarshal(der, &store); err != nil {
		return nil, fmt.Errorf("pki: Key-6: %w", err)
	}
	var pkcs8 []byte
	if store.Algorithm.Algorithm.Equal(oidIITStore) {
		pkcs8, err = decryptIITStore(store.Algorithm.Parameters.FullBytes, store.Data, password)
	} else {
		pkcs8, err = DecryptPKCS8PrivateKey(der, password)
	}
	if err != nil {
		return nil, err
	}
	keys, err := appendPKCS8Keys(nil, pkcs8)
	if err != nil {
		return nil, err
	}
	return &PFX{Keys: keys}, nil
}

// decryptIITStore decrypts body, the key in the older IIT store, with
// params, the SEQUENCE of its check value and of the tail of its ciphertext.
func decryptIITStore(params, body []byte, password string) ([]byte, error) {
	var p struct {
		MAC []byte
		Pad []byte `asn1:"optional"`
	}
	if err := unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("pki: Key-6 store parameters: %w", err)
	}
	ciphertext := append(bytes.Clone(body), p.Pad...)
	if len(p.MAC) != 4 || len(p.Pad) >= dstu9311.BlockSize || len(body) == 0 || len(ciphertext)%dstu9311.BlockSize != 0 {
		return nil, fmt.Errorf("pki: Key-6 store of %d bytes with a tail of %d and a check value of %d", len(body), len(p.Pad), len(p.MAC))
	}
	// GOST 34.311 of the password, then of the hash: 10000 hashes in all.
	key := gost34311.Sum([]byte(password))
	for range 10000 - 1 {
		key = gost34311.Sum(key[:])
	}
	block, err := dstu9311.NewCipher(key[:], dstu9311.DKE1())
	clear(key[:])
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	for i := 0; i < len(ciphertext); i += dstu9311.BlockSize {
		block.Decrypt(ciphertext[i:], ciphertext[i:])
	}
	dstu9311.Destroy(block)
	pkcs8 := ciphertext[:len(body)]
	if unmarshal(pkcs8, new(asn1.RawValue)) != nil {
		return nil, ErrIncorrectPassword
	}
	return pkcs8, nil
}

// DecodeJKS opens a Sun JKS key store (.jks), in which PrivatBank issues
// DSTU 4145 keys: the keys of its private key entries, each followed by the
// key agreement key IIT may add to it, and its X.509 certificates in the
// order of the store, the chains of key entries and trusted certificate
// entries alike. A key is PKCS#8 under the JKS key protector
// (1.3.6.1.4.1.42.2.17.1.1), as ParsePKCS8PrivateKey parses it. The password
// opens the store and every key in it, hashed in UTF-16 big-endian as Java
// does. Six bytes before the store that start with 0x51, which jkurwa skips
// in the files of PrivatBank, are skipped too. A store digest or a key check
// value that does not match is an error wrapping ErrIncorrectPassword.
func DecodeJKS(data []byte, password string) (*PFX, error) {
	entries, err := readJKS(data, JKSPasswords{Store: password})
	if err != nil {
		return nil, err
	}
	out := new(PFX)
	for i, e := range entries {
		if e.pkcs8 != nil {
			if out.Keys, err = appendPKCS8Keys(out.Keys, e.pkcs8); err != nil {
				for _, rest := range entries[i:] {
					clear(rest.pkcs8)
				}
				return nil, err
			}
		}
		for _, c := range e.certs {
			if c != nil {
				out.Certificates = append(out.Certificates, c)
			}
		}
	}
	return out, nil
}

// DecodeJKSKeyStore opens a JKS key store as DecodeJKS does and returns its
// entries with their aliases, chains and creation times, keys of RSA and ECDSA
// too. Keys can have passwords of their own. Two entries under one alias, an
// alias or a certificate it cannot read, and a chain that does not belong to
// its key are errors.
func DecodeJKSKeyStore(data []byte, passwords JKSPasswords) (*KeyStore, error) {
	entries, err := readJKS(data, passwords)
	if err != nil {
		return nil, err
	}
	s := new(KeyStore)
	fail := func(err error) (*KeyStore, error) {
		for _, e := range entries {
			clear(e.pkcs8)
		}
		return nil, err
	}
	aliases := map[string]bool{}
	for _, e := range entries {
		alias, err := parseModifiedUTF8(e.alias)
		if err != nil {
			return fail(err)
		}
		if aliases[alias] {
			return fail(fmt.Errorf("pki: JKS alias %q twice", alias))
		}
		aliases[alias] = true
		out := KeyStoreEntry{Alias: alias, PKCS8: e.pkcs8, Trusted: e.pkcs8 == nil, Created: time.UnixMilli(e.created)}
		for _, c := range e.certs {
			if c == nil {
				return fail(fmt.Errorf("pki: JKS certificate of %q is not X.509: %w", alias, x509.ErrUnsupportedAlgorithm))
			}
			out.Chain = append(out.Chain, KeyStoreCertificate{Certificate: c})
		}
		if err := out.check(); err != nil {
			return fail(err)
		}
		s.Entries = append(s.Entries, out)
	}
	return s, nil
}

// jksEntry is an entry of a JKS key store; a certificate that is not X.509 is
// nil.
type jksEntry struct {
	alias   []byte // in the modified UTF-8 of Java
	created int64  // Unix milliseconds
	pkcs8   []byte // nil for a trusted certificate
	certs   []*x509.Certificate
}

// readJKS checks the digest of a JKS key store and returns its entries with
// the keys decrypted.
func readJKS(data []byte, passwords JKSPasswords) (entries []jksEntry, err error) {
	if len(data) >= 6 && data[0] == 0x51 {
		data = data[6:]
	}
	if len(data) < 12+sha1.Size || binary.BigEndian.Uint32(data) != 0xFEEDFEED {
		return nil, errors.New("pki: not a JKS key store")
	}
	body, digest := data[:len(data)-sha1.Size], data[len(data)-sha1.Size:]
	if subtle.ConstantTimeCompare(jksDigest(body, passwords.Store), digest) != 1 {
		return nil, ErrIncorrectPassword
	}
	defer func() {
		if err != nil {
			for _, e := range entries {
				clear(e.pkcs8)
			}
			entries = nil
		}
	}()

	r := bytes.NewReader(body[4:])
	version, _ := jksUint32(r) // the length check above leaves both in body
	count, _ := jksUint32(r)
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("pki: JKS version %d", version)
	}
	readCertificate := func() (*x509.Certificate, error) {
		certType := []byte("X.509") // version 1 has X.509 only and does not name it
		if version == 2 {
			var err error
			if certType, err = jksBytes(r, 2); err != nil {
				return nil, err
			}
		}
		der, err := jksBytes(r, 4)
		if err != nil {
			return nil, err
		}
		if string(certType) != "X.509" {
			return nil, nil //nolint:nilnil // jksEntry holds nil for a certificate of another type
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("pki: JKS certificate: %w", err)
		}
		return cert, nil
	}
	for range count {
		tag, err := jksUint32(r)
		if err != nil {
			return entries, err
		}
		var e jksEntry
		if e.alias, err = jksBytes(r, 2); err != nil {
			return entries, err
		}
		if binary.Read(r, binary.BigEndian, &e.created) != nil {
			return entries, errJKSShort
		}
		certs := uint32(1)
		switch tag {
		case 1: // PrivateKeyEntry
			protected, err := jksBytes(r, 4)
			if err != nil {
				return entries, err
			}
			alias, err := parseModifiedUTF8(e.alias)
			if err != nil && passwords.Key != nil {
				return entries, err
			}
			pw := jksPassword(passwords.key(alias))
			e.pkcs8, err = jksUnprotect(protected, pw)
			clear(pw)
			if err != nil {
				return entries, err
			}
			entries = append(entries, e) // for the cleanup, before anything else can fail
			if certs, err = jksUint32(r); err != nil {
				return entries, err
			}
		case 2: // TrustedCertEntry
			entries = append(entries, e)
		default:
			return entries, fmt.Errorf("pki: JKS entry of type %d", tag)
		}
		last := &entries[len(entries)-1]
		for range certs {
			cert, err := readCertificate()
			if err != nil {
				return entries, err
			}
			last.certs = append(last.certs, cert)
		}
	}
	if r.Len() != 0 {
		return entries, errors.New("pki: trailing data in the JKS key store")
	}
	return entries, nil
}

// jksDigest returns the digest that ends a JKS key store.
func jksDigest(body []byte, password string) []byte {
	pw := jksPassword(password)
	defer clear(pw)
	h := sha1.New() //nolint:gosec // G401: the JKS store digest is SHA-1
	h.Write(pw)
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(body)
	return h.Sum(nil)
}

// EncodeJKS writes s as a JKS key store of version 2, which Java reads, each
// key under the key protector of Sun and its password. random, normally
// crypto/rand.Reader, provides a 20-byte salt for each key. A zero Created
// becomes the time now.
//
// The protection is what Java had in 1996: a keystream of SHA-1 without
// iterations, so a password must have the strength of a key. Prefer PKCS#12
// where the reader takes it.
//
// JKS holds less than KeyStore. An alias must be in lower case, as Java looks
// it up so, and unique; a key must have the certificate chain, and a
// certificate entry must be Trusted. An entry with a LocalKeyID, attributes
// or certificate names is an error too: ConvertPKCS12ToJKS drops them on
// request.
func EncodeJKS(random io.Reader, s *KeyStore, passwords JKSPasswords) ([]byte, error) {
	out := []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}
	out = binary.BigEndian.AppendUint32(out, uint32(len(s.Entries))) //nolint:gosec // G115: a store in memory has fewer entries
	appendCert := func(c *x509.Certificate) {
		out = append(binary.BigEndian.AppendUint16(out, 5), "X.509"...)
		out = append(binary.BigEndian.AppendUint32(out, uint32(len(c.Raw))), c.Raw...) //nolint:gosec // G115: a certificate is far below 4 GiB
	}
	aliases := map[string]bool{}
	for i := range s.Entries {
		e := &s.Entries[i]
		if err := e.checkJKS(); err != nil {
			return nil, err
		}
		if aliases[e.Alias] {
			return nil, fmt.Errorf("pki: JKS alias %q twice", e.Alias)
		}
		aliases[e.Alias] = true
		alias := modifiedUTF8(e.Alias)
		if len(alias) > 0xFFFF {
			return nil, fmt.Errorf("pki: JKS alias of %d bytes", len(alias))
		}
		tag := uint32(2)
		if e.PKCS8 != nil {
			tag = 1
		}
		out = binary.BigEndian.AppendUint32(out, tag)
		out = append(binary.BigEndian.AppendUint16(out, uint16(len(alias))), alias...) //nolint:gosec // G115: checked above
		created := e.Created
		if created.IsZero() {
			created = time.Now()
		}
		out = binary.BigEndian.AppendUint64(out, uint64(created.UnixMilli()))
		if e.PKCS8 != nil {
			protected, err := jksProtect(random, e.PKCS8, passwords.key(e.Alias))
			if err != nil {
				return nil, err
			}
			out = append(binary.BigEndian.AppendUint32(out, uint32(len(protected))), protected...) //nolint:gosec // G115: a key is far below 4 GiB
			out = binary.BigEndian.AppendUint32(out, uint32(len(e.Chain)))                         //nolint:gosec // G115: a chain in memory
		}
		for _, c := range e.Chain {
			appendCert(c.Certificate)
		}
	}
	return append(out, jksDigest(out, passwords.Store)...), nil
}

// checkJKS checks that JKS can hold e, as EncodeJKS describes.
func (e *KeyStoreEntry) checkJKS() error {
	if err := e.check(); err != nil {
		return err
	}
	switch {
	case strings.ToLower(e.Alias) != e.Alias:
		return fmt.Errorf("pki: JKS alias %q is not in lower case", e.Alias)
	case !utf8.ValidString(e.Alias):
		return fmt.Errorf("pki: JKS alias %q is not UTF-8", e.Alias)
	case e.PKCS8 != nil && len(e.Chain) == 0:
		return fmt.Errorf("pki: the key %q has no certificate, which JKS requires", e.Alias)
	case e.PKCS8 == nil && !e.Trusted:
		return fmt.Errorf("pki: JKS would make the certificate %q trusted", e.Alias)
	case e.LocalKeyID != nil || len(e.Attributes) != 0:
		return fmt.Errorf("pki: JKS has no localKeyID and attributes, which the entry %q has", e.Alias)
	case slices.ContainsFunc(e.Chain, func(c KeyStoreCertificate) bool {
		return c.FriendlyName != "" || c.LocalKeyID != nil || len(c.Attributes) != 0
	}):
		return fmt.Errorf("pki: JKS has no attributes of certificates, which the chain of %q has", e.Alias)
	}
	return nil
}

// jksProtect is the inverse of jksUnprotect with a new salt.
func jksProtect(random io.Reader, pkcs8 []byte, password string) ([]byte, error) {
	data := make([]byte, sha1.Size, 2*sha1.Size+len(pkcs8))
	if _, err := io.ReadFull(random, data); err != nil {
		return nil, fmt.Errorf("pki: JKS salt: %w", err)
	}
	pw := jksPassword(password)
	defer clear(pw)
	data = append(data, pkcs8...)
	jksKeystream(pw, data[:sha1.Size], data[sha1.Size:])
	data = append(data, jksKeyCheck(pw, pkcs8)...)
	return asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidJKSKeyProtector, Parameters: asn1.NullRawValue},
		Data:      data,
	})
}

// jksKeystream XORs data with the keystream of the JKS key protector: block i
// is SHA-1(password ‖ block i−1), block 0 the salt.
func jksKeystream(pw, salt, data []byte) {
	block := salt
	for i := range data {
		if i%sha1.Size == 0 {
			next := sha1.Sum(slices.Concat(pw, block)) //nolint:gosec // G401: the JKS key protector is SHA-1
			block = next[:]
		}
		data[i] ^= block[i%sha1.Size]
	}
}

// jksKeyCheck is the check value of the JKS key protector, SHA-1(password ‖ key).
func jksKeyCheck(pw, key []byte) []byte {
	h := sha1.New() //nolint:gosec // G401: the JKS key protector is SHA-1
	h.Write(pw)
	h.Write(key)
	return h.Sum(nil)
}

// modifiedUTF8 returns s as DataOutput.writeUTF of Java writes it: UTF-16
// units, each on its own in UTF-8, and U+0000 in two bytes.
func modifiedUTF8(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		switch {
		case c != 0 && c < 0x80:
			b = append(b, byte(c))
		case c < 0x800:
			b = append(b, 0xC0|byte(c>>6), 0x80|byte(c&0x3F))
		default:
			b = append(b, 0xE0|byte(c>>12), 0x80|byte(c>>6&0x3F), 0x80|byte(c&0x3F))
		}
	}
	return b
}

// parseModifiedUTF8 is the inverse of modifiedUTF8. Only what modifiedUTF8
// writes is read, so that two aliases never read as one.
func parseModifiedUTF8(b []byte) (string, error) {
	var units []uint16
	for i := 0; i < len(b); {
		c, n := uint16(b[i]), 1
		switch {
		case c&0xE0 == 0xC0 && i+1 < len(b):
			c, n = c&0x1F<<6|uint16(b[i+1]&0x3F), 2
		case c&0xF0 == 0xE0 && i+2 < len(b):
			c, n = c&0x0F<<12|uint16(b[i+1]&0x3F)<<6|uint16(b[i+2]&0x3F), 3
		}
		units = append(units, c)
		i += n
	}
	s := string(utf16.Decode(units))
	if !bytes.Equal(modifiedUTF8(s), b) {
		return "", errors.New("pki: JKS alias is not in the modified UTF-8 of Java")
	}
	return s, nil
}

// jksUnprotect returns the PKCS#8 key in an EncryptedPrivateKeyInfo under the
// JKS key protector: salt(20) ‖ key XOR keystream ‖ SHA-1(password ‖ key),
// keystream block i = SHA-1(password ‖ block i−1), block 0 the salt.
func jksUnprotect(der, pw []byte) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if err := unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("pki: JKS key: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidJKSKeyProtector) {
		return nil, fmt.Errorf("pki: JKS key protection %v: %w", info.Algorithm.Algorithm, x509.ErrUnsupportedAlgorithm)
	}
	n := len(info.Data)
	if n < 2*sha1.Size {
		return nil, errors.New("pki: JKS key cut short")
	}
	salt, masked, check := info.Data[:sha1.Size], info.Data[sha1.Size:n-sha1.Size], info.Data[n-sha1.Size:]
	key := bytes.Clone(masked)
	jksKeystream(pw, salt, key)
	if subtle.ConstantTimeCompare(jksKeyCheck(pw, key), check) != 1 {
		clear(key)
		return nil, ErrIncorrectPassword
	}
	return key, nil
}

// jksPassword is the password as Java hashes it: UTF-16 big-endian.
func jksPassword(password string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(password)) {
		b = binary.BigEndian.AppendUint16(b, c)
	}
	return b
}

func jksUint32(r *bytes.Reader) (uint32, error) {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil {
		return 0, errJKSShort
	}
	return n, nil
}

// jksBytes reads bytes counted by a big-endian length of lenSize bytes, 2 or 4.
func jksBytes(r *bytes.Reader, lenSize int) ([]byte, error) {
	var n uint32
	if lenSize == 2 {
		var n16 uint16
		if binary.Read(r, binary.BigEndian, &n16) != nil {
			return nil, errJKSShort
		}
		n = uint32(n16)
	} else {
		var err error
		if n, err = jksUint32(r); err != nil {
			return nil, err
		}
	}
	if int64(n) > int64(r.Len()) {
		return nil, errJKSShort
	}
	b := make([]byte, n)
	_, _ = r.Read(b) // r holds n bytes or more
	return b, nil
}

// appendPKCS8Keys appends to keys the key of a PKCS#8 key and the key
// agreement key IIT may keep in its attributes. It overwrites pkcs8, the
// plaintext a key file decrypted to, with zeros.
func appendPKCS8Keys(keys []*dstu4145.PrivateKey, pkcs8 []byte) ([]*dstu4145.PrivateKey, error) {
	defer clear(pkcs8)
	key, err := ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	keys = append(keys, key)
	switch agreement, err := ParsePKCS8KeyAgreementKey(pkcs8); {
	case err == nil:
		keys = append(keys, agreement)
	case !errors.Is(err, ErrNoKeyAgreementKey):
		return nil, err
	}
	return keys, nil
}
